# Changelog

## 0.35.0 (2026-12-30)

### Minor Changes

- Changed the default behavior of `allowed_origins=None` from paying any origin to paying no origin (raising a `PaymentError`), making origin authorization opt-in. Added an `ANY_ORIGIN` constant (`"*"`) to explicitly opt into paying any trusted origin, and added `allowed_origins` support to `SessionManager` and `session_manager`. (by @brendanjryan, [#646](https://github.com/tempoxyz/pympp/pull/646))
- Added `mpp.replay.ReplayLedger`, which `tempo.charge()` now uses for transaction, Zone and proof claims. A `tempo.charge()` or `stripe.charge()` without a store, or `Mpp(store=...)`, now raises instead of falling back to memory: pass `MemoryStore()` to opt in. (by @brendanjryan, [#652](https://github.com/tempoxyz/pympp/pull/652))
- Renamed the client class `Mpp` to `PaymentClient` in `mpp.client` and `mpp.client.transport`, keeping `Mpp` as a deprecated alias that emits a `DeprecationWarning`. Extended `mpp.server.pay` to handle FastAPI endpoints directly (without needing `mpp.server.fastapi.pay`), and deprecated `mpp.server.fastapi.pay` in favour of the unified decorator. (by @brendanjryan, [#647](https://github.com/tempoxyz/pympp/pull/647))
- Added `mpp.amount.Amount` and `mpp.address.Address`, which the Tempo and Stripe charge request schemas now parse wire amounts and addresses into; `max_amount` on the Tempo charge and session clients accepts an `Amount`, and `max_amount_decimals` is deprecated. (by @brendanjryan, [#650](https://github.com/tempoxyz/pympp/pull/650))

### Patch Changes

- Consolidated the Payment header auth-param parsing into one RFC 9110 tokenizer. Parsing results are unchanged. (by @brendanjryan, [#651](https://github.com/tempoxyz/pympp/pull/651))
- Added `on_challenge` hook support to `Client`, `PaymentTransport`, `PaymentClient`, and `McpClient`, allowing callers to programmatically decline payments before a Credential is created. Added the `OnChallenge` type alias and `PaymentDeclinedError` error class to support this feature. (by @brendanjryan, [#662](https://github.com/tempoxyz/pympp/pull/662))
- Added a `credential_grace_ms` option to `ServerMethod`, so a custom method can accept a Credential for a payment made in time but presented after its Challenge expires. (by @brendanjryan, [#664](https://github.com/tempoxyz/pympp/pull/664))
- Stopped loading `mpp.x402` when importing `mpp`, the client, the server or the Tempo and Stripe methods; it now loads when an x402 offer or payment is handled. (by @brendanjryan, [#649](https://github.com/tempoxyz/pympp/pull/649))
- Exported `accept_payment.negotiate` as a new public API on `mpp.server`, allowing servers to apply `Accept-Payment` header negotiation to Challenges they build themselves (outside of composed routes). (by @brendanjryan, [#657](https://github.com/tempoxyz/pympp/pull/657))
- The HTTP transport and MCP client decide whether to pay, send the same Credential again or stop through one payment lifecycle state machine, ported from mppx. Behavior is unchanged. (by @brendanjryan, [#645](https://github.com/tempoxyz/pympp/pull/645))
- Added per-call payment limits to `McpClient`: new `max_payments` and `max_resends` parameters on both `__init__` and `call_tool` control how many Credentials a single tool call may create or send again, raising `PaymentLimitExceededError` when exceeded. Extended `PaymentLimitExceededError` with a new `credential` field and `count` reason to surface the last-sent Credential when a call hits its limit. (by @brendanjryan, [#661](https://github.com/tempoxyz/pympp/pull/661))
- Bound credentials to their route in one core check that runs before any method hook, and removed the duplicated checks in the session bootstrap, Tempo memo checks and the Tempo relay. (by @brendanjryan, [#648](https://github.com/tempoxyz/pympp/pull/648))
- Added a `close_settled` option to `supervise_closes`, which answers a payer's close request on a channel with nothing left to collect, so the payer gets its deposit back without waiting to withdraw. (by @brendanjryan, [#659](https://github.com/tempoxyz/pympp/pull/659))

## 0.34.1 (2026-12-28)

### Patch Changes

- Fixed session settles and closes of MACH channels, which now pay fees in a fee stablecoin instead of MACH, which cannot pay fees. A payee paying its own fee now names a stablecoin whose balance covers the fee, and leaves the choice to the chain when it finds none. (by @brendanjryan, [#639](https://github.com/tempoxyz/pympp/pull/639))
- Fixed Tempo charge recovery to return `verification-failed` when a hash payment already counted the mined transfer, as mppx does. Ordinary replays still return `invalid-challenge`. (by @brendanjryan, [#638](https://github.com/tempoxyz/pympp/pull/638))

## 0.34.0 (2026-12-24)

### Minor Changes

- Removed the APIs mppx removed in 0.24.0: the `ServerMethod` `verify` hook (`broadcast` is now required), per-method `on_payment_success`, the session settlement callbacks, the client and server `on_*` shortcuts (use `on(name, handler)`), `currency` on server `tempo.charge()`, `zone_credential_grace(_ms)` and `rebuild_challenge_on_failure`. Passing a removed option now raises a `TypeError`, and the README lists the replacement for each. (by @brendanjryan, [#631](https://github.com/tempoxyz/pympp/pull/631))
- Tempo ID's `create()` required an API-specific `audience` and raised `TypeError` when it was missing, blank, or the issuer's origin or userinfo endpoint. (by @brendanjryan, [#599](https://github.com/tempoxyz/pympp/pull/599))

### Patch Changes

- Changed servers to answer a payment whose outcome is unknown, including a Tempo charge whose broadcast got no receipt, with a 402 `payment-outcome-unknown` problem and no Challenge, instead of an error. The HTTP and MCP clients now send the same Credential again on `payment-outcome-unknown`, and when they stop without a settled payment `PaymentTransport` emits `payment.failed` with a `PaymentOutcomeUnknownError` and `McpClient` raises one carrying the Credential. (by @brendanjryan, [#632](https://github.com/tempoxyz/pympp/pull/632))
- Fixed `payment-outcome-unknown` answering a push payment to always raise `PaymentOutcomeUnknownError` with the transaction hash, regardless of whether a new Challenge is offered, including in the last round. Previously, when no Challenge was present, the 402 response was returned instead of raising. (by @brendanjryan, [#633](https://github.com/tempoxyz/pympp/pull/633))
- Fixed session Credentials with a `cumulativeAmount` or `additionalDeposit` above uint96 failing with an unrelated error: they are now refused as verification failures. (by @brendanjryan, [#629](https://github.com/tempoxyz/pympp/pull/629))
- Fixed `discovery.validate` accepting payment offers without `method`, `intent` or `amount`, and a null `x-payment-info`. (by @brendanjryan, [#624](https://github.com/tempoxyz/pympp/pull/624))
- Made the `store` argument of the Stripe `create` function optional. Tempo charges still need a shared store in live mode; test mode falls back to an in-memory store. (by @brendanjryan, [#630](https://github.com/tempoxyz/pympp/pull/630))
- Fixed the Tempo client accepting charges whose currency is not a TIP-20 token. (by @brendanjryan, [#626](https://github.com/tempoxyz/pympp/pull/626))
- Fixed the Tempo session client signing a second open when the server answers an unacknowledged open with another Challenge: it now raises `PaymentOutcomeUnknownError`, over HTTP and MCP. Added `AttemptOutcome.replaced`, which tells a method that another Credential would replace the one it sent. (by @brendanjryan, [#625](https://github.com/tempoxyz/pympp/pull/625))
- Added `sdk_identifier()` as a new public function in `mpp.methods.stripe.analytics`. Added an optional `store: AtomicStore` parameter to `ChargeIntent.__init__`, `SptPayments.__init__`, and `server.charge`, enabling atomic charge tracking across instances so that a Credential with an unknown outcome can be recovered when sent again. (by @brendanjryan, [#608](https://github.com/tempoxyz/pympp/pull/608))
- Fixed hex EVM address comparison to be case-insensitive when binding Challenges, so a Challenge issued with a checksummed address still matches a request carrying it in lowercase. Added pre-broadcast receipt lookup to refuse charge transactions already included onchain unless this server broadcast them for the same Challenge. The server records each broadcast before sending it, sends nothing if that record can't be written, and keeps the record after any attempted send until the payment settles or the record expires. (by @brendanjryan, [#634](https://github.com/tempoxyz/pympp/pull/634))
- Raised the default sponsor gas cap for Tempo transactions with a key authorization from 8,000,000 to 15,000,000, so a Tempo ID key can make its first sponsored payment. Their default fee budget, the default in-flight sponsor budget and the fee a sponsored session open or top-up reserves grew to match. The default daily fee caps on sponsored session opens and top-ups are unchanged, so they cover fewer transactions with a key authorization. (by @brendanjryan, [#628](https://github.com/tempoxyz/pympp/pull/628))
- Fixed the client paying a Challenge whose `digest` does not match the request body: it now skips the offer, or raises `PaymentError` when no offer matches. (by @brendanjryan, [#627](https://github.com/tempoxyz/pympp/pull/627))
- Fixed the client treating a legacy x402 `X-PAYMENT` Credential on a `HEAD` request as unsent, which made it try to pay again. (by @brendanjryan, [#570](https://github.com/tempoxyz/pympp/pull/570))
- Changed an access key's charge to leave the fee token to the chain, as mppx does, instead of picking one from the key's spending limits. Set `fee_token` on `tempo.charge()` to choose one the key can spend. (by @brendanjryan, [#614](https://github.com/tempoxyz/pympp/pull/614))

## 0.33.2 (2026-12-23)

### Patch Changes

- Added `settlement.success` and `settlement.failed` server events, which report a session's settlements and closes on every `Mpp` the session method is configured on. Deprecated the `on_session_settlement` and `on_session_settlement_failure` callbacks of `tempo.session()` in favor of these events. (by @brendanjryan, [#601](https://github.com/tempoxyz/pympp/pull/601))
- Added support for the Tempo x402 facilitator's `nonce-v1` recipient binding: clients sign the payout commitment, and servers forward its salt to the facilitator on verify and settle. (by @brendanjryan, [#564](https://github.com/tempoxyz/pympp/pull/564))
- Fixed `PaymentTransport` paying a later offer when `max_payment` or `authorize` refuses the selected one: the request now fails with `PaymentLimitExceededError`, as mppx does. (by @brendanjryan, [#620](https://github.com/tempoxyz/pympp/pull/620))
- Fixed servers on Python 3.11.0 to 3.11.4 failing to read a `Payment` credential when the `Authorization` header also carries another scheme with a quoted parameter. (by @brendanjryan, [#621](https://github.com/tempoxyz/pympp/pull/621))
- Added `MppError` with a stable `code`, plus `errors.find` and `errors.code`, and gave the SDK's errors machine-readable codes, which `to_problem_details()` now includes. Added `reason` to `VerificationFailedError` so callers can stop parsing error messages. (by @brendanjryan, [#592](https://github.com/tempoxyz/pympp/pull/592))

## 0.33.1 (2026-12-22)

### Patch Changes

- Extracted duplicate `_now_ms` helper functions into a shared `mpp._time` module. Removed local `_now_ms` definitions from `_schedule.py`, `_store.py`, `_verification.py`, `sponsor_budget.py`, `store.py`, and `stores/sql.py` in favour of the centralised implementations. (by @brendanjryan, [#611](https://github.com/tempoxyz/pympp/pull/611))
- Split `mpp.methods.tempo.client` into private modules for charge policy, transaction building, Zone payments and Zone withdrawal lookup; the public API and behavior did not change. (by @brendanjryan, [#617](https://github.com/tempoxyz/pympp/pull/617))
- Removed the unused internal `_match_transfer_calldata` function from `mpp/methods/tempo/intents.py` and deleted its associated test class, completing a cleanup of dead code. (by @brendanjryan, [#610](https://github.com/tempoxyz/pympp/pull/610))
- Fixed auth-param parsing to accept only SP and HTAB (RFC 9110 OWS) as whitespace, rejecting other Unicode whitespace characters. Extended auth-param key parsing to accept all `tchar` characters (not just alphanumerics, `_`, and `-`) and improved boundary detection between payment challenges and adjacent auth schemes. (by @brendanjryan, [#598](https://github.com/tempoxyz/pympp/pull/598))
- Fixed `try_claim` on `RedisStore` returning `True` when Redis dropped the replay marker as soon as it was written, which happened when the Redis server's clock had already passed the claim's deadline. The claim now fails instead. (by @brendanjryan, [#616](https://github.com/tempoxyz/pympp/pull/616))
- Stripe charge failures now raise `StripeChargeError`, whose `code` says why the charge failed and whose `outcome` says whether money may have moved. Added `MppError` with a stable `code`, plus `errors.find` and `errors.code`, and `to_problem_details()` now includes the `code`. (by @brendanjryan, [#595](https://github.com/tempoxyz/pympp/pull/595))
- Added `x402_offers_network` to `ChargeIntent`, which checks the facilitator's `GET /supported` endpoint before offering x402 payments to ensure the facilitator supports the charge's network. Routes with a custom `settle` hook, no facilitator, or SIWX skip the check, and failed or timed-out checks default to offering rather than withholding. (by @brendanjryan, [#576](https://github.com/tempoxyz/pympp/pull/576))
- Added an `on_record_error` hook to the Stripe machine payments methods and `record_crypto_payment`, called with the error and a `RecordErrorPayment` when a settled stablecoin payment could not be recorded as a Stripe PaymentIntent. The payment carries the amount, transaction hash, metadata and idempotency key needed to record it again later, such as from a queue. (by @brendanjryan, [#594](https://github.com/tempoxyz/pympp/pull/594))

## 0.33.0 (2026-12-21)

### Minor Changes

- Breaking: aligned the store interface with mppx's `Store` module, so `Store.put` takes an optional `ttl_ms` (custom stores must accept `put(key, value, *, ttl_ms=None)`) and the built-in stores keep values put with it in mppx's expiring record, which pympp and mppx both read. Added mppx's `AtomicStore` protocol (`update` with `Change`, `UpdateConflictError`) and `try_claim`/`release_claim` replay claims. (by @brendanjryan, [#603](https://github.com/tempoxyz/pympp/pull/603))
- Removed the store methods mppx's `Store` lacks, so the base store has only `get`, `put` (with optional `ttl_ms`) and `delete`, plus `AtomicStore.update` and the `try_claim`/`release_claim` helpers. Breaking: removed `put_if_absent`, `put_if_absent_until`, `put_until` and `compare_and_set` from `Store` and every built-in store (`MemoryStore`, `RedisStore`, `SQLiteStore`, `SQLStore`), and the `ExpiringStore`, `ExpiringPutStore` and `CompareAndSetStore` protocols. Use `mpp.store.try_claim(store, key, expires, owner)`/`release_claim` instead of `put_if_absent`/`put_if_absent_until` for replay claims, `update(key, fn)` returning a `Change` instead of `compare_and_set`, and `put(key, value, ttl_ms=...)` instead of `put_until`. Charge, proof, zone and session bootstrap replay claims now use `try_claim` with an expiry; session channel stores, sponsorship limits, sponsor budgets and sponsored admission use `update`, so `SponsorBudget.store`, `SessionSponsorshipLimit.store` and the Tempo ID `create(store=...)` take an `AtomicStore`. Replay keys written by earlier releases still block replays after upgrading: forever when they had no expiry, otherwise until it. `SQLiteStore` now runs each write in its own `BEGIN IMMEDIATE` transaction, so concurrent `update` calls across connections wait for each other instead of failing with `database is locked`. (by @brendanjryan, [#603](https://github.com/tempoxyz/pympp/pull/603))

### Patch Changes

- Added `Challenge.is_same_payment()` to check whether two Challenges request the same payment, ignoring per-issuance fields such as `id`, `expires`, nonce metadata and Tempo session snapshots. (by @brendanjryan, [#561](https://github.com/tempoxyz/pympp/pull/561))
- Added an `spt` option to the Stripe `charge()` client for wallets that already hold a Shared Payment Token: pass the token, or a callback that returns it for the challenge's terms, instead of `create_token` and `payment_method`, as mppx does. (by @brendanjryan, [#558](https://github.com/tempoxyz/pympp/pull/558))
- Fixed proof Credential replay protection to use the fallback store when no store is configured. Proof Credentials were reusable until Challenge expiry and became single use per Challenge by default. (by @brendanjryan, [#563](https://github.com/tempoxyz/pympp/pull/563))
- Added `response_headers` and `challenge` to `PaymentCheck`, so payment checks can add headers, such as proof requests, to 402 responses. Each header the `challenge` callback returns must be listed in `response_headers`. (by @brendanjryan, [#560](https://github.com/tempoxyz/pympp/pull/560))
- Fixed the HTTP and MCP clients paying a fresh Challenge after a server answered a sent Credential with `payment-expired`, which could pay twice. They now return that answer and only send the same Credential again when the server offers its Challenge again. (by @brendanjryan, [#600](https://github.com/tempoxyz/pympp/pull/600))
- Defaulted the Stripe Base rail's x402 facilitator to `https://x402.org/facilitator` in test mode. Made live mode raise a `ValueError` unless a `facilitator` or a custom `settle` is passed. (by @brendanjryan, [#597](https://github.com/tempoxyz/pympp/pull/597))
- Accepted TIP-1165 pre-authorized proof signatures from access keys not yet registered on-chain. (by @brendanjryan, [#568](https://github.com/tempoxyz/pympp/pull/568))
- Added `livemode` to the Stripe client and server `charge()` functions, so Challenges say which Stripe mode they are for. Made a client configured for one mode skip a Challenge for the other mode, so it pays another offer or raises a `NoMethodFoundError` that names the mismatch. (by @brendanjryan, [#566](https://github.com/tempoxyz/pympp/pull/566))
- Added `MppError` with a stable `code`, plus `errors.find` and `errors.code` to read it through a cause chain. `PaymentError` is now an `MppError`, and `to_problem_details()` includes its `code`. (by @brendanjryan, [#591](https://github.com/tempoxyz/pympp/pull/591))
- Fixed Stripe idempotency conflicts to be treated as invalid Challenges (raising `CredentialReplayedError`) rather than unknown outcomes, covering additional error signals including HTTP 409, `idempotency_key_in_use` codes, and the `idempotent-replayed` response header. (by @brendanjryan, [#569](https://github.com/tempoxyz/pympp/pull/569))
- Fixed the Stripe charge method to raise `CredentialReplayedError` for a replayed PaymentIntent of any status, not only `succeeded`. Previously a replayed PaymentIntent in another status, such as `requires_action` or `requires_payment_method`, did not report the replay. (by @brendanjryan, [#565](https://github.com/tempoxyz/pympp/pull/565))
- Fixed `NoMethodFoundError` to sanitize server-supplied values in error messages by replacing non-printable and non-ASCII characters with `?` and truncating long strings, preventing control characters from appearing in error output. (by @brendanjryan, [#596](https://github.com/tempoxyz/pympp/pull/596))
- Stopped facilitator error text from reaching 402 responses. Clients now see only the facilitator's reason code or a generic message. (by @brendanjryan, [#573](https://github.com/tempoxyz/pympp/pull/573))
- Added the `DEFAULT_KEY_AUTHORIZATION_MAX_GAS` constant and a `has_key_authorization` keyword argument to `get_policy`, so transactions with an inline key authorization get a higher default gas cap (8,000,000). (by @brendanjryan, [#571](https://github.com/tempoxyz/pympp/pull/571))
- Fixed an issue where the Tempo client would attempt push or Zone payments even when the resulting Credential would be too large for a server to read. Added a pre-payment size check that raises a `ValueError` instead of moving funds that no server could accept. (by @brendanjryan, [#567](https://github.com/tempoxyz/pympp/pull/567))
- Added `x402_extensions` to `charge()` and `ChargeIntent` for declaring x402 extensions (such as Bazaar discovery) in `PAYMENT-REQUIRED` responses. Forwarded the client's payment payload extensions (other than the SIGN-IN-WITH-X proof and route binding) and resource (without query string and fragment) to the facilitator on verify and settle. (by @brendanjryan, [#562](https://github.com/tempoxyz/pympp/pull/562))
- Added a `payment_required` hook to identity provers, which answers a 402 to an unpaid request with proof, such as a sign-in-with-x signature, before the client pays. Added `mpp.x402.siwx.prover()`, an identity prover that signs sign-in-with-x challenges through this hook. (by @brendanjryan, [#593](https://github.com/tempoxyz/pympp/pull/593))
- Added `ChannelOpening` dataclass and `on_channel_opening` callback to `SessionMethod` and `session()`, allowing callers to inspect and persist a signed open credential before it is sent. Added `valid_before` field to `SessionContext` to bound channel open transactions to a caller-specified deadline. (by @brendanjryan, [#577](https://github.com/tempoxyz/pympp/pull/577))
- Fixed `settle="after-handler"` routes returning an unawaited coroutine instead of a 402 when settlement failed after the handler ran. (by @brendanjryan, [#605](https://github.com/tempoxyz/pympp/pull/605))
- Added an optional `stage` field to `ServerPaymentFailedPayload` that names the verification step that raised a payment failure, such as `sendRawTransaction`, `preflightSponsorship` or `tryClaim`. (by @brendanjryan, [#575](https://github.com/tempoxyz/pympp/pull/575))
- Added `OfferUnavailableError`. Stripe stablecoin charges under 0.01 on single-method routes now raise it instead of taking a payment Stripe can't record; composed routes drop only the unavailable offer and serve the others. (by @brendanjryan, [#572](https://github.com/tempoxyz/pympp/pull/572))
- Added payment hints to HTTP 402 problem detail responses, quoting offer terms and recovery guidance for each error type. Fixed a double-period bug in `MalformedCredentialError` when the reason string already ends with a period. (by @brendanjryan, [#574](https://github.com/tempoxyz/pympp/pull/574))
- Added a `prepare_broadcast` callback parameter to `ChargeIntent` and the `charge()` server function, allowing an async hook to receive the final serialized transaction bytes before broadcast, such as to persist a broadcast fence. Fixed reverted transaction receipts to raise `VerificationError` instead of `InternalPaymentError`, since a reverted transaction is a final non-retryable outcome. (by @brendanjryan, [#579](https://github.com/tempoxyz/pympp/pull/579))
- Added a `currencies` option to `SessionManager` and `session_manager()` that limits which TIP-20 currencies the manager pays sessions in. Fixed management credential retries to pick a fresh Challenge in the channel's currency, so servers that offer one session Challenge per currency are paid correctly. (by @brendanjryan, [#602](https://github.com/tempoxyz/pympp/pull/602))
- Added `settle='after-handler'` route option for EVM charges settled by an x402 facilitator, which checks the Credential without spending it, runs the handler, and only settles (via `await result.with_receipt(response)`) when the handler's response status is under 400. Includes process-local Credential claim tracking to prevent duplicate charges across concurrent or replayed requests. (by @brendanjryan, [#580](https://github.com/tempoxyz/pympp/pull/580))

## 0.32.2 (2026-12-16)

### Patch Changes

- Updated the README server and client quick start to match the Python quickstart on mpp.dev. (by @brendanjryan, [#589](https://github.com/tempoxyz/pympp/pull/589))

## 0.32.1 (2026-12-15)

### Patch Changes

- Fixed the client's default transport and internal HTTP clients ignoring `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` and failing on `NO_PROXY` entries or proxy URLs httpx can't use; addresses in a `NO_PROXY` range such as `fd7a:115c:a1e0::/48` or `100.64.0.0/10` go direct; loopback hosts always go direct, and `trust_env=False` turns proxies off. A `PaymentTransport` or `SiwxTransport` built without `inner` stays direct unless given `trust_env=True`, so an enclosing client's `trust_env=False` is kept. Added the reason each offered challenge was rejected to `NoMethodFoundError`, and changed `InsufficientBalanceError` to show amounts in token units. (by @brendanjryan, [#585](https://github.com/tempoxyz/pympp/pull/585))

## 0.32.0 (2026-12-15)

### Minor Changes

- Changed `Credential.from_authorization` and `Receipt.from_payment_receipt` to reject padded base64url tokens. Kept legacy padded Credentials working in server verification and custom payment methods with a one-time warning. (by @brendanjryan, [#583](https://github.com/tempoxyz/pympp/pull/583))

## 0.31.9 (2026-12-15)

### Patch Changes

- Fixed the Tempo client paying a retried purchase on Tempo while an earlier Zone withdrawal for it was still unresolved. (by @brendanjryan, [#584](https://github.com/tempoxyz/pympp/pull/584))

## 0.31.8 (2026-12-15)

### Patch Changes

- Fixed composed x402 routes whose offers differ in `digest`: requests with a body now get a 402 that keeps every Payment Challenge, not a `TypeError`. (by @brendanjryan, [#578](https://github.com/tempoxyz/pympp/pull/578))

## 0.31.7 (2026-12-15)

### Patch Changes

- Changed the default Tempo token order to OUSD, then USDC.e, then pathUSD, so auto-swap and fee-token selection now spend and pay gas in OUSD first. Fee-token selection now matches mppx: payers pay gas in the charge currency only when it covers the amount plus gas, access keys pay gas in the charge currency when it covers the amount plus gas (else in funded pathUSD their spending limits cover, treating a limit or balance that can't be read as possibly covering gas), swap from currencies their spending limits cover and pay swap and MACH fees in pathUSD first, and fee-token fallbacks never pick pathUSD when its balance reads as zero or a token known to be short when another balance could not be read. (by @brendanjryan, [#533](https://github.com/tempoxyz/pympp/pull/533))

## 0.31.6 (2026-12-15)

### Patch Changes

- Challenge parsing rejected a padded or standard-alphabet base64 `request`, matching mppx. (by @brendanjryan, [#555](https://github.com/tempoxyz/pympp/pull/555))

## 0.31.5 (2026-12-14)

### Patch Changes

- Updated `eth-abi` version constraint to support `<7` (previously `<6`) and bumped `diff-cover` dev dependency from `10.6.0` to `12.0.0`. (by @brendanjryan, [#552](https://github.com/tempoxyz/pympp/pull/552))
- Added an async HTTPX client, a Server alias and Tempo charge shortcuts. Accepted Decimal route prices and exposed terminal responses on both payment result types. (by @brendanjryan, [#544](https://github.com/tempoxyz/pympp/pull/544))
- Added a FastAPI payment decorator and let decorated endpoints declare only the payment arguments they use. Preserved framework path and query parameters. (by @brendanjryan, [#542](https://github.com/tempoxyz/pympp/pull/542))

## 0.31.4 (2026-12-14)

### Patch Changes

- Added isolated wheel checks for optional extras, the FastAPI quickstart and the minimum supported core dependencies. (by @brendanjryan, [#545](https://github.com/tempoxyz/pympp/pull/545))
- Fixed key set fetching to skip payment when using an mpp `PaymentTransport` client, ensuring JWKS requests are never paid for by passing the `mpp.payment_attempted` extension flag. (by @brendanjryan, [#532](https://github.com/tempoxyz/pympp/pull/532))
- Added FastAPI and card-only Stripe install options, kept the combined Stripe and Tempo extra, and allowed compatible dependency upgrades. Fixed the FastAPI quickstart and added install hints for missing Tempo dependencies. (by @brendanjryan, [#543](https://github.com/tempoxyz/pympp/pull/543))
- Fixed parsing of `WWW-Authenticate` headers to reject challenges that violate the auth-param grammar. Added validation to disallow tab characters as the separator between the Payment scheme and its auth-params, and to reject control characters (other than HTAB) inside quoted-string values, including escaped ones. (by @brendanjryan, [#547](https://github.com/tempoxyz/pympp/pull/547))

## 0.31.3 (2026-12-13)

### Patch Changes

- Fixed memo matching for Tempo charge transfers by passing the requested memo to transfer verification, ensuring the primary transfer is correctly matched against the memo specified in the charge request. (by @brendanjryan, [#539](https://github.com/tempoxyz/pympp/pull/539))
- Refused Zone credentials for a Tempo charge challenge with a server memo, as hash credentials already are, and reported the issued memo in payment events under stable binding. (by @brendanjryan, [#539](https://github.com/tempoxyz/pympp/pull/539))

## 0.31.2 (2026-12-11)

### Patch Changes

- Fixed a bug where the 402 response connection was not released before quoting a Zone fee, which could deadlock when the fee quote shared the same connection pool. The 402 response body is now buffered and the connection freed prior to any fee quote call. (by @brendanjryan, [#530](https://github.com/tempoxyz/pympp/pull/530))

## 0.31.1 (2026-12-11)

### Patch Changes

- Fixed duplicate Zone withdrawals when retrying an unresolved payment after its Challenge expires. A withdrawal that settled too late to be redeemed is now reported once, with `ZoneSettlementPendingError.redeemable` set to `False`, so it can be reconciled instead of paid again. (by @brendanjryan, [#483](https://github.com/tempoxyz/pympp/pull/483))
- Fixed the session client trusting server-reported amounts: recovering a channel from a server snapshot now relies only on a voucher signed by the channel's own signer, advanced by the request amount, instead of the snapshot's unsigned `required_cumulative` and `spent`. A higher deposit the server reports is used only after it is confirmed on chain, and only when the local deposit cannot fund the next voucher. (by @brendanjryan, [#525](https://github.com/tempoxyz/pympp/pull/525))
- Fixed session credential source validation to check the credential source against the channel payer on `topUp` and `close` operations, rejecting sources that do not match the payer address or chain ID. (by @brendanjryan, [#526](https://github.com/tempoxyz/pympp/pull/526))
- Fixed session closes that paid out less than the recorded spend to report "unrecovered" instead of "closed", and settled charges made while a close was settling. Changed `tempo.session()` to raise `TypeError` at construction when its store lacks `compare_and_set`, since session charges and credits need atomic updates. (by @brendanjryan, [#523](https://github.com/tempoxyz/pympp/pull/523))
- Fixed a retried Zone payment whose new Challenge changed terms (such as the amount) for the same server, recipient and route sending a second withdrawal while an earlier one was unresolved. It now raises `ZoneSettlementPendingError` until the earlier withdrawal's outcome is known, or for at most 5 minutes once its Challenge can no longer be redeemed, while other servers, routes and resources still pay on their own. Its own terms keep failing closed until its outcome is known.
- Added an optional `can_handle_request` predicate to `ClientMethod`, and a `request` argument to `PaymentRuntime.challenge_candidates` and `order_challenges`, so the Tempo method checks whether a Zone offer is payable for the server that sent it. (by @brendanjryan, [#524](https://github.com/tempoxyz/pympp/pull/524))
- Fixed rejection of retired root key signatures in charge proofs and session close authorizations. Added config commitment checks (TIP-1107) so accounts that registered a config are no longer able to sign proofs or close authorizations with their retired root key. (by @brendanjryan, [#528](https://github.com/tempoxyz/pympp/pull/528))
- Tempo RPC errors for an HTTP error status, including those from Zone payments, charge verification and hosted fee payers, no longer include the request URL, which may carry an API key in its path or query. (by @brendanjryan, [#529](https://github.com/tempoxyz/pympp/pull/529))
- Added `spending_fee` to `TempoMethod` and an optional `spending_fee` field to `ClientMethod`, so the client's `max_payment` and `authorize` options count a fee paid on top of a challenge's amount (such as a Zone withdrawal fee), and an offer the fee takes over `max_payment` is skipped for the next one. A withdrawal whose fee rose after it was counted, or that replaces one found bounced, is checked against both again before it is sent, and resuming a withdrawal already sent counts no new fee. (by @brendanjryan, [#527](https://github.com/tempoxyz/pympp/pull/527))
- Fixed `challenges_payment_required_header` to raise a `TypeError` when composed x402 offers with mixed `digest` settings (body-binding vs. non-body-binding) cannot share a single `PAYMENT-REQUIRED` header. Same-terms offers that differ only in route binding are now silently dropped without adding an error to the header. (by @brendanjryan, [#522](https://github.com/tempoxyz/pympp/pull/522))
- Zone withdrawals are no longer sent when Tempo's latest block can't be read, and a missing Zone receipt no longer counts as proof the transaction never landed. Once a withdrawal's Challenge can no longer be redeemed, a send still waiting on the Zone is waited on only briefly before its receipt is read by hash, a late settlement found after its caller stopped waiting is kept for the next caller from its origin, and a withdrawal whose outcome stays unknown blocks its terms for at most 300 seconds more before they pay again. (by @brendanjryan, [#483](https://github.com/tempoxyz/pympp/pull/483))

## 0.31.0 (2026-12-08)

### Minor Changes

- Added a requirement that push (hash, Zone) and proof credentials must present a challenge carrying a per-issuance nonce; without one, `InvalidChallengeError` is raised, matching mppx's `challengeNonce: false` behavior. Changed the nonce format to 16 random bytes encoded as base64url, and updated misbound-memo errors on push payments to raise `VerificationError` instead of `CredentialReplayedError`. (by @brendanjryan, [#505](https://github.com/tempoxyz/pympp/pull/505))
- Added `credential_grace` / `credential_grace_ms` parameters to `ChargeIntent` and `charge()`, extending the late-credential grace period to `hash` credentials (not just `zone`), and deprecated the narrower `zone_credential_grace` / `zone_credential_grace_ms` parameters. Fixed the push-payment client flow to raise `PaymentOutcomeUnknownError` with the transaction hash instead of silently returning a 402, so callers can reconcile an on-chain payment that the server rejected. (by @brendanjryan, [#506](https://github.com/tempoxyz/pympp/pull/506))

### Patch Changes

- Added `ServerMethod.rebuild_challenge_on_failure`, which builds the retry Challenge after a failed verification from a fresh `resolve_request` call, as mppx's `rebuildChallengeOnFailure` does. (by @brendanjryan, [#507](https://github.com/tempoxyz/pympp/pull/507))
- Added `ExpiringPutStore` protocol and `put_until` method to `MemoryStore`, `RedisStore`, `SQLStore`, and `SQLiteStore`, enabling writes with an absolute expiry deadline that replaces any existing value and its prior expiry. (by @brendanjryan, [#502](https://github.com/tempoxyz/pympp/pull/502))
- Paid requests rejected with a 401 that carries no receipt are now resent once with refreshed identity headers and the same Payment credential while the Challenge has not expired. (by @brendanjryan, [#463](https://github.com/tempoxyz/pympp/pull/463))
- Changed the Stripe charge method to treat `metadata` as a per-route default rather than a fixed field, so each route can set its own Stripe `metadata`. (by @brendanjryan, [#501](https://github.com/tempoxyz/pympp/pull/501))
- Added recovery of a paid Tempo charge whose response was lost: sending the same `Credential` again for the same request returns the original `Receipt` once without settling again. (by @brendanjryan, [#504](https://github.com/tempoxyz/pympp/pull/504))
- Fixed normalization of high-s secp256k1 signatures when signing configurable account vouchers. Signatures from KMS/HSM backends that return the high-s form are now converted to their low-s equivalent (with flipped parity) before submission, matching the behavior expected by Tempo. (by @brendanjryan, [#503](https://github.com/tempoxyz/pympp/pull/503))
- Sponsored session opens now required a content request and counted against a rolling sponsorship allowance shared with zero-capture closes. An open over the allowance got a challenge without `feePayer` so the client could retry self-paid, and a close over it fell back to unsponsored. (by @brendanjryan, [#518](https://github.com/tempoxyz/pympp/pull/518))
- Fixed challenge parsing to match mppx: `parse_www_authenticate` finds the `Payment` challenge in a multi-scheme `WWW-Authenticate` value, accepts an empty `realm`, and rejects non-string echo fields instead of coercing them. (by @brendanjryan, [#515](https://github.com/tempoxyz/pympp/pull/515))
- Added `retry_after` to `PaymentError`, `VerificationFailedError` and `VerificationError`, which servers send as a `Retry-After` header when a payment fails. (by @brendanjryan, [#481](https://github.com/tempoxyz/pympp/pull/481))
- Fixed the server reading a Payment credential from inside another scheme's quoted parameters: commas in quoted strings no longer split the field, so the server reads the same Payment credential it counts. (by @brendanjryan, [#480](https://github.com/tempoxyz/pympp/pull/480))
- Fixed the order of mode validation checks in the Tempo client so that an explicit `push` request against a challenge with a memo reports the correct refusal reason regardless of the `supportedModes` list. (by @brendanjryan, [#478](https://github.com/tempoxyz/pympp/pull/478))

## 0.30.0 (2026-12-08)

### Minor Changes

- `BodyDigest.compute` and server Challenges now issue body digests in the RFC 9530 byte-sequence form (`sha-256=:<base64>:`), matching mppx. Compare digests with `BodyDigest.verify` or `BodyDigest.canonical` rather than as strings. (by @brendanjryan, [#513](https://github.com/tempoxyz/pympp/pull/513))

## 0.29.0 (2026-12-07)

### Minor Changes

- Changed routes that bind no body to check a Credential's digest against the HTTP request's own body, as mppx does, instead of refusing every digest; `validate_credential`, `broadcast_credential` and the `pay` decorator do this when given `http_request` without `body`, so a route that binds another value with `body=` must pass it to both `validate_credential` and `broadcast_credential`. Servers keep issuing colonless digests and accept the RFC 9530 form (`sha-256=:<base64>:`) that mppx issues, in Challenges and x402 bindings. (by @brendanjryan, [#509](https://github.com/tempoxyz/pympp/pull/509))

## 0.28.1 (2026-12-07)

### Patch Changes

- Changed the Tempo client to pay a charge's 32-byte `methodDetails.memo` on the primary transfer in place of the attribution memo and to send memo-less splits as plain transfers, as mppx clients do. Servers accept such payments without the attribution memo only for fee-sponsored charges without a body digest, as the mppx server does, and refuse to issue a server-memo charge that is unsponsored, bound to a request body or whose memo is not 32 bytes of hex. (by @brendanjryan, [#500](https://github.com/tempoxyz/pympp/pull/500))
- Fixed Credential payload and source validation to match mppx's `Credential.deserialize` behavior, rejecting non-object payloads and non-string sources. Updated `format_authorization` to follow mppx's `Credential.serialize` key ordering and truthy-source logic. (by @brendanjryan, [#508](https://github.com/tempoxyz/pympp/pull/508))

## 0.28.0 (2026-12-04)

### Minor Changes

- Changed `CredentialReplayedError` to respond with 402 `invalid-challenge` and a fresh challenge instead of 403 `verification-failed`, as mppx does. The HTTP and MCP clients now treat an `invalid-challenge` answer to a credential they sent as final and never pay again, and a request whose `Authorization` header carries a payment credential beside another scheme is never paid again either. Clients from earlier pympp releases pay that fresh challenge, so upgrade clients before servers. (by @brendanjryan, [#487](https://github.com/tempoxyz/pympp/pull/487))

### Patch Changes

- Added secret key rotation: `Mpp` and `verify_or_challenge` accept `secret_key=[current, *previous]`, issuing Challenges with the first key and verifying them with any. (by @brendanjryan, [#490](https://github.com/tempoxyz/pympp/pull/490))
- Added a new `MultipleCredentialsError` public exception class and exposed it via `mpp` and `mpp.server` package namespaces. The server now returns a 400 Bad Request response when a request carries more than one Payment credential across `Authorization` and `Payment-Authorization` headers or within a comma-joined field. (by @brendanjryan, [#488](https://github.com/tempoxyz/pympp/pull/488))
- Added `max_payment` and `authorize` spending options to `PaymentTransport` and `Mpp`, which check any payment method's charge before a credential is created and raise `PaymentLimitExceededError` when they refuse it. (by @brendanjryan, [#494](https://github.com/tempoxyz/pympp/pull/494))
- Fixed Tempo charges that set a server memo: servers no longer offer push for them and reject hash credentials, and clients pay them by pull. Push payments now require the primary transfer to carry the Challenge's attribution memo and skip transfers bound to other Challenges. (by @brendanjryan, [#469](https://github.com/tempoxyz/pympp/pull/469))
- Updated package metadata to add keywords and link to the mpp.dev homepage, documentation, repository, and changelog URLs. (by @brendanjryan, [#479](https://github.com/tempoxyz/pympp/pull/479))
- Fixed validation of challenge metadata to reject non-string keys or values, raising a `ValueError` when `meta` is not a dictionary of strings to strings. (by @brendanjryan, [#466](https://github.com/tempoxyz/pympp/pull/466))
- Reformatted a docstring in `TempoMethod` to improve line wrapping and readability, with no functional or API changes. (by @brendanjryan, [#468](https://github.com/tempoxyz/pympp/pull/468))
- Fixed expired and invalid challenges raising errors instead of silently returning their 402 responses to the caller. A `PaymentExpiredError` or `InvalidChallengeError` is now raised when the initial unpaid request receives an expired or invalid challenge, consistent with mppx behavior. (by @brendanjryan, [#493](https://github.com/tempoxyz/pympp/pull/493))
- Patched viem's transitive `ws` dependency to version 8.23.0 in the mppx test fixtures to address CVE-2026-140009 (GHSA-37g9-w4hg-h9qr). (by Shane da Silva, [#498](https://github.com/tempoxyz/pympp/pull/498))
- Fixed unquoted auth-param value parsing to strictly enforce RFC 9110 token rules (`1*tchar`), rejecting non-token characters (e.g. backslashes, slashes) and empty token values with a `ParseError`. (by @brendanjryan, [#464](https://github.com/tempoxyz/pympp/pull/464))
- Bumped `yarl` dependency from `1.24.5` to `1.25.1` across `tempo`, `stripe`, and `mcp` extras. (by Parv Ahuja, [#443](https://github.com/tempoxyz/pympp/pull/443))
- Added a `digest=True` route option to `charge()` that binds each issued Challenge to the incoming request body, mirroring mppx's `digest` route option. Zone clients now resume a withdrawal whether a server's digest is colonless or in the RFC 9530 byte-sequence form. (by @brendanjryan, [#491](https://github.com/tempoxyz/pympp/pull/491))
- The Tempo charge refused push payments for sponsored (`feePayer`) challenges on both client and server, and rejected charge requests naming zero or more than ten splits, as mppx does. (by @brendanjryan, [#496](https://github.com/tempoxyz/pympp/pull/496))
- Stopped a 403 identity rejection from saying that no payment was settled when the request carried a Payment Credential, as mppx does. (by @brendanjryan, [#497](https://github.com/tempoxyz/pympp/pull/497))
- Composed routes now order and filter their Payment offers by the client's `Accept-Payment` header. (by @brendanjryan, [#489](https://github.com/tempoxyz/pympp/pull/489))
- Fixed a test assertion in the split memo strictness tests to handle potentially `None` memo values by coercing them to empty strings before sorting. (by @brendanjryan, [#476](https://github.com/tempoxyz/pympp/pull/476))
- Fixed 402 responses to include the specific reason a credential was rejected (e.g. `malformed-credential`, `invalid-challenge`, `payment-expired`) rather than always returning the generic `payment-required` problem type. The internal `verify_or_challenge` logic was refactored to propagate rejection errors through a private `_verify_or_challenge` helper, with no changes to the public API. (by @brendanjryan, [#486](https://github.com/tempoxyz/pympp/pull/486))
- Fixed `format_www_authenticate` to raise `ValueError` when given a non-RFC 3339 `expires` value, and fixed `format_payment_receipt` to raise `ValueError` when the receipt status is not `"success"`. A settled payment's `Payment-Receipt` is still sent with the status its method returned, as in mppx. (by @brendanjryan, [#495](https://github.com/tempoxyz/pympp/pull/495))
- Added HTTPS-only mode to both the server and client. The server can now be configured (via `require_https` parameter or the `MPP_REQUIRE_HTTPS` environment variable) to return a 400 error instead of a payment challenge for non-HTTPS requests, and the client can be configured to refuse sending credentials to non-HTTPS URLs on non-loopback hosts. (by @brendanjryan, [#492](https://github.com/tempoxyz/pympp/pull/492))
- Fixed 403 identity rejection responses to return an `application/problem+json` access-denied Problem Details body (RFC 9457) instead of plain text, aligning with mppx behavior. (by @brendanjryan, [#485](https://github.com/tempoxyz/pympp/pull/485))

## 0.27.1 (2026-11-30)

### Patch Changes

- Added `Settlement`, which a custom EVM `settle` hook can return to report settlement `extensions`. Facilitator settle extensions now reach the receipt and the x402 `PAYMENT-RESPONSE` header. (by @brendanjryan, [#450](https://github.com/tempoxyz/pympp/pull/450))
- Added two new public error classes, `InsufficientBalanceError` and `SpendingLimitExceededError`, to `mpp.errors` and the top-level `mpp` namespace. The Tempo charge client and session open/top-up transactions now raise these typed errors before signing when the pre-signing gas estimate simulation reverts due to an insufficient token balance or exceeded access key spending limit, rather than silently falling back to the default gas limit. (by @brendanjryan, [#461](https://github.com/tempoxyz/pympp/pull/461))
- Session opens now reject a Credential whose `source` is not the payer the signed transaction authenticates, as mppx does. (by @brendanjryan, [#446](https://github.com/tempoxyz/pympp/pull/446))
- Fixed a race condition in Zone sender tag derivation where a slow retry could overwrite a newer block's tags with older ones, using compare-and-swap semantics instead of block hash comparison. Improved error messages for underivable sender tags to report the specific reason (no withdrawal found, or too many candidates). (by @brendanjryan, [#460](https://github.com/tempoxyz/pympp/pull/460))
- Fixed paying from a Zone whose RPC redacts outbox events from receipts. Added `sender_tags` to `ZoneSettlementPendingError`, listing every sender tag a pending withdrawal may carry. (by @brendanjryan, [#458](https://github.com/tempoxyz/pympp/pull/458))

## 0.27.0 (2026-11-23)

### Minor Changes

- Restricted payment method names to lowercase letters (a-z), as the spec requires: parsing and formatting a Challenge now reject any other name, and `Mpp` refuses one at startup. Custom methods that use digits, hyphens, underscores, colons or capitals must be renamed. (by @brendanjryan, [#447](https://github.com/tempoxyz/pympp/pull/447))
- Added TIP-1166 configurable account voucher signers: `voucher_signer=ConfigurableAccount(...)` on the session client and `configurable_vouchers=True` on the server `session()` (off by default), with `SignerConfigChangedError` and `ConfigurableVouchersUnsupportedError`. Servers now record each channel's opening commitment (looking it up on chain once for channels stored without one) and reject primitive vouchers on channels the escrow bound to a configurable account. (by @brendanjryan, [#432](https://github.com/tempoxyz/pympp/pull/432))

### Patch Changes

- Bound a session credential's source to the channel's funding payer rather than the voucher signer, so a delegated voucher signer still names the funding account; the server accepts only the channel payer as the source and checks voucher signing authority separately (mppx#1326). (by @brendanjryan, [#448](https://github.com/tempoxyz/pympp/pull/448))
- Fixed Tempo session voucher and close authorization verification to reject secp256k1 signatures with a high `s` value, which Tempo does not accept onchain, matching the behavior of mppx. Voucher signing now normalizes a signer's high-`s` signature to its low-`s` equivalent. (by @brendanjryan, [#454](https://github.com/tempoxyz/pympp/pull/454))
- Fixed base64url decoding of credentials, receipts and the challenge `request` and `opaque` parameters to reject characters outside the base64url alphabet instead of discarding them; a challenge whose `opaque` is not base64url now fails to parse. Credentials now require the challenge echo's `id`, `realm`, `method`, `intent` and `request` to be strings, as mppx's `ChallengeEcho` schema does. (by @brendanjryan, [#456](https://github.com/tempoxyz/pympp/pull/456))
- Fixed quoted-string auth-param parsing to follow RFC 9110 quoted-pair semantics: a backslash yields the next character, so `\uXXXX` reads as `uXXXX` instead of being decoded. Formatting now rejects characters above U+00FF in bound parameters (`realm`, `id`, `method`, `intent`, `digest`, `expires`, `header`), and `Mpp` raises `ValueError` at construction for such a realm (explicit or from the environment) or method intent. `description` still writes `\uXXXX` escapes, and the MCP transport keeps the configured description in its challenges. Clients now refuse a challenge whose bound parameter a pre-upgrade server escaped as `\uXXXX`, before creating a credential, and raise `LegacyUnicodeEscapedChallengeError` when no other challenge is payable. (by @brendanjryan, [#449](https://github.com/tempoxyz/pympp/pull/449))
- Fixed auth-param parsing to require comma separators between auth-params, following the grammar `auth-param *( OWS "," OWS auth-param )`. Whitespace-separated or otherwise malformed auth-params are now correctly rejected with a `ParseError`. (by @brendanjryan, [#455](https://github.com/tempoxyz/pympp/pull/455))

## 0.26.0 (2026-11-18)

### Minor Changes

- Added Zone payments to the Tempo charge method: clients pay by withdrawing from a Zone balance with the new `zone` option, and servers accept Zones with the `zones` option, with an opt-in `zone_credential_grace_ms` for zone credentials settled before their challenge expired. Added the `Zone` configuration class, `ZoneSettlementPendingError` and `ZoneWithdrawalBouncedError`. (by @brendanjryan, [#407](https://github.com/tempoxyz/pympp/pull/407))

### Patch Changes

- Fixed Zone payments so a withdrawal that settles after its Challenge expires is never paid twice, and a server accepts its late credential only within an explicitly configured grace. Once a server accepts that credential, a new Challenge with the same terms pays again. (by @brendanjryan, [#438](https://github.com/tempoxyz/pympp/pull/438))
- Added `x402_extra` parameter to `ChargeIntent` and `charge()` for passing custom fields into x402 payment requirements' `extra` object. Added `facilitator_pay_to()` helper and `pay_to()` function to retrieve a facilitator's `payTo` address via `GET /supported`, along with the `SupportsSupported` protocol, `SupportedKind`/`SupportedResponse` types, and `supported()` method on `HttpFacilitator`. (by @brendanjryan, [#442](https://github.com/tempoxyz/pympp/pull/442))
- Rejected challenges whose `header` auth-param is anything but `Payment-Authorization` (ASCII case-insensitive), and made a constructed challenge raise `ValueError` for any other value, including an empty one. A received challenge's `header` is now echoed in its credential exactly as the server spelled it, while locally created challenges emit the canonical `Payment-Authorization`. (by @brendanjryan, [#437](https://github.com/tempoxyz/pympp/pull/437))
- Fixed `McpClient` to pay a new Challenge offered after a refused Credential, such as the real charge after a zero-amount Tempo proof is refused for insufficient credit. `McpClient` also resent the same Credential, rather than signing another, when the same Challenge was offered again. (by @brendanjryan, [#441](https://github.com/tempoxyz/pympp/pull/441))

## 0.25.0 (2026-11-16)

### Minor Changes

- Added x402 Sign-In with X (SIWX) support, allowing wallets that prove their address to access resources without payment. Introduced the new `mpp.x402.siwx` module with `SiwxOptions`, `SiwxTransport`, `VerifiedProof`, and related types/functions, and added an optional `siwx` parameter to `mpp.methods.evm.server.charge` and `ChargeIntent`. (by @brendanjryan, [#430](https://github.com/tempoxyz/pympp/pull/430))

## 0.24.0 (2026-11-16)

### Minor Changes

- Added identity verification primitives (`mpp.identity`) and the Tempo ID provider (`mpp.extensions.identity.tempo`, installable via `pympp[tempo-id]`), enabling routes to require verified identity in addition to payment. Extended `PaymentTransport` and `Mpp` with an optional `identity` parameter for client-side provers, and added `identity` and `rejection` fields to `PaymentVerified` and `PaymentRequired` respectively. (by @brendanjryan, [#423](https://github.com/tempoxyz/pympp/pull/423))

### Patch Changes

- Made `client_id` optional in `tempo.server.create` (defaults to `None`, accepting any app's tokens). Added `'dpop'` and `'tempo-id-token'` to `REQUEST_HEADERS`. Also limited serving a stale key set to one hour after it loaded, accepted extra spaces in the `Authorization` header, rejected requests as unavailable when the DPoP replay store fails, and made the client prover leave a Payment Credential already in `Authorization` in place. (by @brendanjryan, [#425](https://github.com/tempoxyz/pympp/pull/425))
- Fixed edge cases in Tempo ID token verification: a DPoP proof whose ID has a lone surrogate is rejected as malformed instead of as a replay store outage, only a failing replay store rejects as unavailable, the key set records a failed refetch even when it serves the stale set so the 30-second retry limit holds, and a remembered key set error no longer accumulates tracebacks. (by @brendanjryan, [#427](https://github.com/tempoxyz/pympp/pull/427))

## 0.23.0 (2026-11-10)

### Minor Changes

- Added an `origin` parameter to `session()`, `SessionMethod.__init__`, and `SessionMethod.create_session_credential` to explicitly pin the HTTP origin for credential creation and channel recovery. Extended realm boundary enforcement to cover Tempo session payments in addition to zero-amount Tempo charges, fixing a relay attack vector in both `PaymentTransport` and `McpClient`. Fixed `SessionManager` to forward `trusted_tempo_realms` to its internal `PaymentTransport`.
- Clients now refuse a Tempo session Challenge whose realm isn't the request host, and no longer reuse or adopt stored channels without a matching origin, as mppx does. Servers that use a realm other than their hostname (for example the `FLY_APP_NAME` or `HEROKU_APP_NAME` default) should set `realm` to their host, or clients pin it with `trusted_tempo_realms`. Open channels stored before this release have no origin and raise "Session channel origin mismatch": close or delete them, or use a separate channel store per origin. (by @brendanjryan, [#399](https://github.com/tempoxyz/pympp/pull/399))

### Patch Changes

- Removed unused `pyjwt` pin from the `tempo` and `stripe` extras in `pyproject.toml`. (by @brendanjryan, [#402](https://github.com/tempoxyz/pympp/pull/402))

## 0.22.0 (2026-11-09)

### Minor Changes

- Made `Mpp`, Tempo and EVM charges, `tempo.session` and x402 `payment_middleware` raise `RuntimeError` at startup in production (`MPP_ENV=production`, or platforms such as AWS Lambda, Fly or Vercel) when they would fall back to an in-memory replay store; pass a shared store such as `RedisStore` or `SQLStore` with `store=` or `Mpp(store=...)`, or an explicit `MemoryStore()` to keep instance-local protection, as mppx does. Made EVM claims in an explicitly passed `MemoryStore` expire after the authorization's `validBefore`. (by @brendanjryan, [#413](https://github.com/tempoxyz/pympp/pull/413))
- Added `rpc_url_for_chain` as a new public function in `mpp.methods.tempo`. Added an optional `http_request` parameter to `Mpp.validate_credential` and `Mpp.broadcast_credential` to enforce route scope binding, and enriched `ChargeIntent` settlement details with `payer_verified`, `transaction_hash`, and `valid_before` fields. (by @brendanjryan, [#414](https://github.com/tempoxyz/pympp/pull/414))

### Patch Changes

- Added `SQLStore`, an atomic key-value store on Postgres or SQLite with single-statement writes, as mppx's `Store.sql()` does. Added the `postgres` extra (`asyncpg`). (by @brendanjryan, [#405](https://github.com/tempoxyz/pympp/pull/405))
- Relay validation now reported the payload's settlement details instead of an empty `details` dict. Deeply nested keychain signatures no longer overflowed the stack in `_canonical_signature`. (by @brendanjryan, [#415](https://github.com/tempoxyz/pympp/pull/415))
- Fixed sponsorship slot tracking to reserve daily capacity before the signed simulation is sent to the RPC, since a signed simulation can be reconstructed and broadcast outside the client. Replaced the `_SendTracker` wrapping approach with a dedicated `before_sponsor_exposure` callback parameter on `send_credential_transaction` and `broadcast_top_up_transaction`. (by @brendanjryan, [#409](https://github.com/tempoxyz/pympp/pull/409))

## 0.21.0 (2026-11-09)

### Minor Changes

- Added an `http_client` parameter to the Tempo client `charge()` and `TempoMethod`. Every RPC call the payer makes goes through the given `httpx.AsyncClient`, so it can send a Tempo API key in the `tempo-api-key` header to the hosted RPC (`https://api.tempo.xyz/rpc`), as the server side already allowed. (by @brendanjryan, [#397](https://github.com/tempoxyz/pympp/pull/397))
- Added OUSD as a third default auto-swap currency (after pathUSD and USDC.e) and introduced a `fallback: bool = True` field on `AutoSwap` that, when set to `False`, restricts swaps exclusively to the currencies listed in `token_in`.
- Fixed unsponsored Tempo session opens and top-ups signing an auto-swap that bought the transaction fee on top of the deposit, which servers reject. A payer holding less of the channel token than the fee now fails locally with a `TransactionError`. (by @brendanjryan, [#395](https://github.com/tempoxyz/pympp/pull/395))
- Fixed session top-ups to preserve the `auto_swap` swap policy from `SessionContext` when performing automatic channel top-ups. Added optional `auto_swap: bool | AutoSwap | None = None` parameter to the public `top_up_channel_if_needed` and `post_top_up` methods to allow callers to explicitly pass a swap policy override. (by @brendanjryan, [#396](https://github.com/tempoxyz/pympp/pull/396))
- Added `PaymentSimulationError`, a new public exception class (subclass of `VerificationError`) that is raised when a sponsored transaction fails its pre-broadcast `eth_call` simulation. The error tags the failing phase (`"sender"` or `"sponsored"`), sender address, fee payer, and payment token, matching the structure of mppx's `preflightSponsorship` errors to allow callers to distinguish payer failures from sponsor failures without parsing node messages. A node rejection other than an execution failure, such as a sponsor's insufficient fee token balance, still raises the error it raised before (`InternalPaymentError` for charges, `VerificationFailedError` for sessions), with the tagged `PaymentSimulationError` as its cause, as mppx does. (by @brendanjryan, [#408](https://github.com/tempoxyz/pympp/pull/408))
- Added client-side spending policy options (`currencies`, `expected_recipients`, `max_atomic_amount`, `max_amount`, `max_amount_decimals`) to the `session()` function and `SessionMethod` for Tempo session payments. These new optional parameters allow filtering and rejecting session offers based on currency, recipient, and per-unit amount, while explicit channel closes bypass the policy. (by @brendanjryan, [#393](https://github.com/tempoxyz/pympp/pull/393))
- Added support for machine-token (MACH) charge payments via a new `_machine_token` module implementing first-party swapper routes. Added `machineTokenEnabled` field to `MethodDetails` and `ChargeInput` schemas, and a `machine_token_enabled` parameter to the `charge()` server function, enabling clients holding MACH to pay through the canonical swapper which atomically settles the charge currency to the recipient. (by @brendanjryan, [#403](https://github.com/tempoxyz/pympp/pull/403))

### Patch Changes

- Removed unused `pyjwt` pin from the `tempo` and `stripe` extras in `pyproject.toml`. (by @brendanjryan, [#400](https://github.com/tempoxyz/pympp/pull/400))
- Fixed sponsored transaction simulation to include the fee payer signature in `eth_call` requests, as Tempo nodes (v1.18+) recover the fee payer only from `feePayerSignature` and otherwise bill the sender. The sender simulation now runs at the transaction's exact gas limit, without fees, so a gas limit too low for the mined transaction is refused. The local fee payer then signs a simulation-only copy with a small gas buffer, clamped to its sponsor policy, after the sender simulation passes, ensuring a reverting transaction is never signed for. A sponsored simulation without the full gas buffer (a hosted fee payer's, whose signature binds the client's gas, or a local one clamped by the sponsor policy) passes when it fails only by running out of gas. (by @brendanjryan, [#401](https://github.com/tempoxyz/pympp/pull/401))
- Added a `max_markers` parameter (default 1024) to `credit` and `credit_channel` that caps a channel's live credit idempotency markers, raising `RuntimeError` for a new key at the cap while recorded keys still replay. Fixed the session client to accept a close receipt whose final spend credits lowered, and `SessionManager.spent` now reports that final spend. (by @brendanjryan, [#398](https://github.com/tempoxyz/pympp/pull/398))
- Added `fee_policy` parameter to `charge()` and `payer_fee_policy` field on `TempoMethod` for client-controlled per-gas, priority, and total-fee ceilings on unsponsored Tempo transactions. Enforced default payer fee budgets in both the charge client and session layer, rejecting excessive RPC gas-price quotes and worst-case total fees before signing.
- Set the default sender-funded total budget to 0.1 USD to cover the static gas floor at the default per-gas ceiling, and honored operator fee policies for server-funded session transactions.
- Released settlement reservations after pre-signing fee refusal while keeping charged requests served. Deferred overlapping settlements until the existing reservation resolves or expires, preserving its credit floor. (by @brendanjryan, [#404](https://github.com/tempoxyz/pympp/pull/404))

## 0.20.0 (2026-11-03)

### Minor Changes

- Added `NoMethodFoundError`, `ChallengeCandidate`, `OrderChallenges`, `RemoteFeePayer`, `ChargeMode`, and `ProofCredentialPayload` to the public API, and added `order_challenges` parameter to `PaymentTransport`, `Mpp`, and `McpClient`. Removed `feePayerUrl` from `MethodDetails` and changed `PaymentTransport` behavior so an unpayable 402 now raises `NoMethodFoundError` instead of returning the response, matching mppx. (by @brendanjryan, [#368](https://github.com/tempoxyz/pympp/pull/368))
- Added `fee_token` parameter to the `charge` client method, allowing callers to explicitly specify the token used to pay transaction fees for unsponsored charges. This is useful for access keys whose spending limits do not cover the default fee token. (by @brendanjryan, [#391](https://github.com/tempoxyz/pympp/pull/391))
- Changed `SessionManager.fetch()` to pin each manager instance to the HTTP origin of its first request, rejecting requests to any other origin with a `ValueError`. Redirects are no longer followed even when `follow_redirects=True` is passed (a 3xx response is returned instead), preventing session credentials from leaking to a different origin. Added an `origin` field to `ChannelEntry` so stored channels are bound to their manager's origin, and reopening a channel from a different origin now raises rather than silently reusing the credential. (by @brendanjryan, [#386](https://github.com/tempoxyz/pympp/pull/386))
- Added new session features including `SessionSnapshot` type with serialization helpers, `SponsorshipLimit`, `ResolveSessionChannelId`, and `PreflightContext`/`PreflightFn` types. Extended `session()`, `session_manager()`, `SessionManager`, and `SessionMethod` with new optional parameters (`auto_swap`, `bootstrap`, `trusted_tempo_realms`, `voucher_state_max_age`, `charge_on_acceptance`, `sponsorship_limit`, `resolve_channel_id`), and added `preflight` field to `ServerMethod`. (by @brendanjryan, [#369](https://github.com/tempoxyz/pympp/pull/369))

### Patch Changes

- Bind local sponsored charges to a single transaction per challenge and serialize pending charges per payer and currency before simulation. Preserve claims through unknown outcomes. Configured stores now require compare-and-set support for local sponsorship; use a shared atomic backend across instances. (by @brendanjryan, [#381](https://github.com/tempoxyz/pympp/pull/381))
- Local fee sponsorship verifies secp256k1, P256 and WebAuthn root signatures before co-signing. Keychain senders are refused locally because root-account simulation does not enforce access-key authorization or spending limits; use an independently authorizing hosted sponsor for access keys. Multisig and forged envelopes remain refused.
- Local charge sponsorship requires route-level `fee_payer=True`; configuring a local account alone leaves routes unsponsored so access-key clients retain a payable path. Hosted sponsorship still defaults on. (by @brendanjryan, [#368](https://github.com/tempoxyz/pympp/pull/368))
- Bounded `WWW-Authenticate` and authentication-parameter parsing at 64 KiB, so oversized challenges are rejected before they are scanned. (by @brendanjryan, [#373](https://github.com/tempoxyz/pympp/pull/373))
- Fixed `BodyDigest.verify` to accept RFC 9530 byte-sequence digest format (`sha-256=:<base64>:`) in addition to the existing plain format, and added tests covering both valid and malformed byte-sequence inputs. (by @brendanjryan, [#378](https://github.com/tempoxyz/pympp/pull/378))
- Fixed parsing of `WWW-Authenticate` challenge headers to reject malformed auth-params (sequential consumption matching mppx behaviour), invalid `digest` formats (must start with `sha-256=`), and invalid `expires` values (must be RFC 3339 date-time with timezone). (by @brendanjryan, [#371](https://github.com/tempoxyz/pympp/pull/371))
- Fixed receipt parsing to reject non-canonical timestamp formats and non-string base fields, aligning validation with mppx's `Receipt` schema requirements. (by @brendanjryan, [#372](https://github.com/tempoxyz/pympp/pull/372))
- Fixed the issuer's opaque string being re-encoded canonically when echoed back in credentials. The challenge now preserves and echoes the issuer's original opaque encoding unchanged, as required by the protocol (clients MUST NOT modify opaque). (by @brendanjryan, [#377](https://github.com/tempoxyz/pympp/pull/377))
- Fixed a bug where opaque string reuse incorrectly compared decoded values using Python's `True == 1` / `False == 0` equality, causing bool/int mismatches to be treated as unchanged. Canonical base64url encodings are now compared instead of decoded values. (by @brendanjryan, [#382](https://github.com/tempoxyz/pympp/pull/382))
- Bound sponsored session top-ups with atomic rolling per-payer and aggregate fee allowances. Retain usage after successful and uncertain transactions so sequential top-ups cannot reset the sponsor's budget. Share the compare-and-set store and policy across instances using a sponsor.
- Sponsored sessions now require a compare-and-set backend; incompatible stores fail when configured or attached. Sponsored top-ups must be signed by the channel payer and consume allowance only after preflight simulation, immediately before submission. Defaults allow five top-ups per channel payer and 100 across the sponsor in a rolling day; configure the policy for the deployment's traffic and acceptable spend. The aggregate fee budget is independent of per-transaction fee overrides. (by @brendanjryan, [#379](https://github.com/tempoxyz/pympp/pull/379))
- Zero-amount charge proofs are now claimed under mppx's `mppx:charge:proof:<challenge id>` store key, which session bootstrap already uses, so a proof accepted by one can't be accepted again by the other and stores shared with mppx see the same claims. (by @brendanjryan, [#383](https://github.com/tempoxyz/pympp/pull/383))
- Stop automatic retries after submitting an x402 authorization so repeated offers cannot create multiple independently spendable payments for one request. (by @brendanjryan, [#368](https://github.com/tempoxyz/pympp/pull/368))
- Preserve uncertain Stripe settlements without offering replacement payments, retaining the original credential for reconciliation. (by @brendanjryan, [#375](https://github.com/tempoxyz/pympp/pull/375))
- Persist server close transaction expiry separately from payer close requests so cancellation cannot reopen spending while an earlier close can still settle. (by @brendanjryan, [#376](https://github.com/tempoxyz/pympp/pull/376))
- Fixed receipt recovery after Tempo `ExpiringNonceReplay` broadcast errors by extending the already-known transaction regex to match this error pattern. Added tests covering both JSON-RPC response and exception forms of the error. (by @brendanjryan, [#389](https://github.com/tempoxyz/pympp/pull/389))
- Fixed a bug where shared challenge bindings were not properly released after failed or rejected sponsored charge attempts. Refactored the admission release logic to track individual attempt IDs within a shared binding, ensuring bindings are only deleted once all concurrent attempts have safely concluded.
- When replicas share an admission store, drain old replicas before allowing upgraded replicas to accept sponsored charges. Older versions cannot read the new ownership fields and reject same-transaction retries against new bindings. Existing legacy bindings remain conservatively retained until expiry or definitive transaction reconciliation; do not clear admission records during the upgrade. (by @brendanjryan, [#388](https://github.com/tempoxyz/pympp/pull/388))
- Fixed a bug where a sponsored challenge that expired during RPC round-trip preparation could still be signed by rechecking the validity floor immediately before transaction signing. (by @brendanjryan, [#390](https://github.com/tempoxyz/pympp/pull/390))

## 0.19.0 (2026-11-02)

### Minor Changes

- Added MPP session server support for the Tempo payment channel protocol, introducing a comprehensive set of new public modules and APIs (`mpp.methods.tempo.session`, `mpp.methods.tempo.session.abi`, `mpp.methods.tempo.session.chain`, `mpp.methods.tempo.session.protocol`, `mpp.methods.tempo.session.server`, and related submodules) for managing payment channel lifecycles including open, top-up, settle, close, and voucher operations. Also added CI support for mppx session interop harness tests. (by @brendanjryan, [#363](https://github.com/tempoxyz/pympp/pull/363))
- Added the `mpp.methods.tempo.session.client` module with `SessionManager`, `SessionMethod`, `session`, `session_manager`, and supporting types (`ChannelEntry`, `ChannelStore`, `JsonChannelStore`, `MemoryChannelStore`, `PaymentResponse`, etc.) for paying metered APIs through a single TIP-1034 payment channel. Extended `ChallengeContext` with optional `request` and `fetch` fields, and updated `PaymentRuntime.create_credential` to accept matching optional parameters. Added a `session-metered-api` Docker Compose example demonstrating 500 sub-cent calls, automatic top-ups, and a cooperative close. (by @brendanjryan, [#363](https://github.com/tempoxyz/pympp/pull/363))

## 0.18.0 (2026-10-29)

### Minor Changes

- Aligned Tempo sponsorship, the Tempo client and x402 facilitators with mppx. Sponsored Tempo charges now check the transaction with two `eth_call` simulations, first from the sender and then as the final sponsored transaction, instead of `tempo_simulateV1`, which public Tempo RPCs refuse. A route asking for `fee_payer` on a server with no sponsor no longer advertises sponsorship; sponsorship stays opt-in per route. EVM offers ignore `fee_payer` and accept `external_id`, so one route can compose sponsored Tempo offers with EVM/x402 offers. A Tempo client built with `charge()` without `chain_id` or `rpc_url` pays on the chain the challenge names (mainnet or Moderato) instead of skipping it; pinned clients and directly built `TempoMethod`s keep their chain, and `allowed_chain_ids` is checked against the chain actually signed on. `HttpFacilitator` takes `create_auth_headers` for per-endpoint headers, and `mpp.x402.cdp.facilitator()` (the new `cdp` extra) authenticates to Coinbase's facilitator with a CDP API key, as `@coinbase/x402` does. (by @brendanjryan, [#365](https://github.com/tempoxyz/pympp/pull/365))

## 0.17.0 (2026-10-28)

### Minor Changes

- Added a `select_offers` hook to `Mpp` for narrowing which composed offers are advertised to clients, with the new public types `ServerOffer`, `OfferSelectionContext`, and `SelectOffers`. (by @brendanjryan, [#346](https://github.com/tempoxyz/pympp/pull/346))
- Added `mpp.x402.fastapi.payment_middleware` and the supporting `Negotiator` class, enabling MPP payments on routes already protected by the official x402 FastAPI middleware. Added a new `x402` optional dependency extra (`pip install "pympp[x402]"`) covering `fastapi`, `x402`, `eth-account`, and related packages. (by @brendanjryan, [#353](https://github.com/tempoxyz/pympp/pull/353))
- Added `SponsorBudget` to cap a local fee payer's aggregate in-flight sponsored fees across processes, with a new `sponsor_budget` parameter on `ChargeIntent` and `server.charge`. Added `CompareAndSetStore` protocol and implemented atomic `compare_and_set` on `MemoryStore`, `RedisStore` (requires `EVAL`), and `SQLiteStore` to support shared budget state. A store without usable `compare_and_set`, such as Redis denying `EVAL`, falls back to a process-scoped budget with a warning. (by @brendanjryan, [#354](https://github.com/tempoxyz/pympp/pull/354))
- Added `auto_swap` to the Tempo `charge()` client (`True` or an `AutoSwap` with currencies and slippage): when the payer lacks the charge currency, it buys the shortfall through the Tempo stablecoin DEX in the same transaction, or raises `InsufficientFundsError` when no fallback currency can fund it. (by @brendanjryan, [#347](https://github.com/tempoxyz/pympp/pull/347))
- Added x402 v2 client support to `mpp.x402`, exposing `X402Challenge`, `x402_challenges`, `is_x402_challenge`, and `payment_response` as new public API. Added a complete `examples/x402-client/` example demonstrating a pympp client paying a Coinbase x402 server on a local Anvil chain. (by @brendanjryan, [#362](https://github.com/tempoxyz/pympp/pull/362))
- Added a Base USDC rail to Stripe machine payments: `deposit_addresses['base']` enables `payments.base.charge()` and `default_methods(base=...)`, recording Base charges in Stripe. (by @brendanjryan, [#350](https://github.com/tempoxyz/pympp/pull/350))
- Added `PaymentMiddleware` ASGI middleware to `mpp.server.asgi` that gates HTTP requests behind a payment handler, returning a `402` challenge to unpaid clients and injecting `Payment-Receipt` headers into successful responses. Supports any ASGI-compatible framework and handles body binding, body replay, and non-HTTP scope pass-through. (by @brendanjryan, [#345](https://github.com/tempoxyz/pympp/pull/345))
- Added the OpenAPI payment discovery module (`mpp.discovery`) with `generate`, `generate_proxy`, and `validate` functions and supporting route and issue types. (by @brendanjryan, [#349](https://github.com/tempoxyz/pympp/pull/349))

### Patch Changes

- Tempo charge clients now reject primary and split recipients that are not 20-byte addresses, and transfer amounts outside uint256, before signing, so every transfer argument encodes as exactly one ABI word and the amount caps bound the signed amount. (by @brendanjryan, [#360](https://github.com/tempoxyz/pympp/pull/360))
- Added nightly mutation testing (mutmut) and coverage-guided fuzzing (atheris) infrastructure for protocol-critical modules. Includes GitHub Actions workflows, Makefile targets, fuzz harnesses for header parsers and transaction decoders, and a Hypothesis profile for deterministic mutation test runs. (by @brendanjryan, [#359](https://github.com/tempoxyz/pympp/pull/359))
- Added property-based tests for the server engine, challenge binding, and unit conversion, along with concurrency stress tests covering exactly-once settlement, replay-store claims, and client transport credential isolation. Registered a new `stress` pytest marker for heavy concurrency runs gated behind `MPP_STRESS=1`. (by @brendanjryan, [#357](https://github.com/tempoxyz/pympp/pull/357))
- Added a public API snapshot (`api/public-api.txt`) with a CI check to detect unintended API changes, and improved the CI coverage pipeline by adding branch coverage ratcheting, diff-cover checks for changed lines, and Redis service containers for all test matrix runs. (by @brendanjryan, [#356](https://github.com/tempoxyz/pympp/pull/356))
- Added property-based, store-contract, and engine-event test suites mirroring the mppx TypeScript test suite. No public API changes were made. (by @brendanjryan, [#355](https://github.com/tempoxyz/pympp/pull/355))
- Fixed several correctness issues in the server engine. Out-of-band `validate_credential` and `broadcast_credential` no longer guess between separately configured methods that share the credential's name and intent (they may settle through different replay stores): pass `request=` and it must match exactly one of them, or the credential is refused; copies from one configuration, such as one per accepted currency, still settle without it. Custom scope matching is now enforced during credential verification, percent-encoded URL paths stay distinct in signed scopes and resource fields, header encoding handles non-ASCII bytes, and intent callbacks must return `Validation` results. (by @brendanjryan, [#343](https://github.com/tempoxyz/pympp/pull/343))
- Added Stripe Connect settlement (`connect`) to Stripe SPT charges and to Tempo payments recorded through `MachinePayments`. The settlement stays server-side, out of the challenge, and is validated before the payment settles. (by @brendanjryan, [#348](https://github.com/tempoxyz/pympp/pull/348))
- Fixed several bugs flagged by fuzzing, mutation, and adversarial tests: converted `RecursionError` from deeply nested JSON in `_b64_decode` to a proper `ParseError`; added correct lone-surrogate handling in body digest serialization to match JavaScript's `JSON.stringify`/`TextEncoder` behaviour; wrapped `rlp.DecodingError` in `decode_fee_payer_envelope` as `ValueError` and propagated it as `VerificationError` in `ChargeIntent`; rejected nonzero call values in sponsored swap patterns; and gave each `Mpp` event handler an isolated snapshot of the payload so one listener's mutations cannot affect subsequent handlers or the returned payment data. (by @brendanjryan, [#361](https://github.com/tempoxyz/pympp/pull/361))
- Enabled pyright strict mode across `src` and refactored internal type checks to use new `TypeGuard` helpers (`is_dict`, `is_mapping`, `is_list`). Added explicit `__all__` lists to public modules to codify existing exports. (by @brendanjryan, [#358](https://github.com/tempoxyz/pympp/pull/358))

## 0.15.1 (2026-10-26)

### Patch Changes

- Added behavior contract tests that pin observable server and client behavior (status codes, problem types, headers, event names, challenge bindings, and offer ordering) before the engine refactor. (by @BrendanRyan, [#340](https://github.com/tempoxyz/pympp/pull/340))

## 0.15.0 (2026-10-25)

### Minor Changes

- Mapped server verification errors to payment errors. `VerificationError` now subclasses `VerificationFailedError`, so invalid credentials return a 402 with a fresh challenge instead of escaping as an unhandled exception. Added `CredentialReplayedError`, a `VerificationError` subclass with status 403 and the `verification-failed` problem type, for Tempo transaction hashes that were already used or are being settled by a concurrent request, and for settled transfers whose memo is bound to another challenge. The `pay` decorator answers it with a final 403 and no `WWW-Authenticate` challenge, so auto-paying clients do not pay again for a payment that already settled. Added `InternalPaymentError` (status 500) for RPC, fee payer and configuration failures, missing receipts, and any non-cancellation failure after a Tempo transaction is broadcast. Its message is generic and the original exception is kept only as `__cause__`. Servers and the MCP transport re-raise it without a retry challenge, so clients are not asked to pay again for a payment that may have landed. (by @BrendanRyan, [#291](https://github.com/tempoxyz/pympp/pull/291))
- Added client-side spend policy to the Tempo charge client. `max_atomic_amount` caps the challenge amount in base units, and `max_amount` caps it in token units using a required `max_amount_decimals`. Caps are validated when the method is created, and a `max_amount` with more significant fractional digits than `max_amount_decimals` is rejected instead of rounded. Caps require an explicit `currency=` or `currencies=` pin, and offers in any other currency are skipped and rejected. `expected_recipients` requires the primary recipient and every split recipient to be in an allowlist (case-insensitive). Offers outside the chain pin, caps or expected recipients are skipped during challenge selection and rejected before signing, using one shared check. (by @BrendanRyan, [#287](https://github.com/tempoxyz/pympp/pull/287))
- Exposed the verified payer as `payer` on `Validation` and on server-side `Receipt`s returned by verification (route handlers, `verify_or_challenge`, `Mpp.broadcast_credential`, and payment success events); it is never serialized into the `Payment-Receipt` header. Tempo charges report the transaction sender for pull-mode credentials and the sender of the matched transfers for hash credentials. Tempo pull-mode credentials that carry a source are now rejected unless the source is on the charge chain and names the transaction sender, fee payer envelopes must be signed by their declared sender, and fee payer co-signing may not change the sender. Added public `parse_pkh_source` and `PkhSource` to `mpp.methods.tempo`. (by @BrendanRyan, [#285](https://github.com/tempoxyz/pympp/pull/285))
- Bound MCP challenges to their receiving tool via a new required `tool` parameter on `create_challenge` and `verify_or_challenge`; the `@pay` decorator derives a stable identity from the handler's module and qualified name unless explicitly overridden. Prevented HTTP clients from retrying payments when caller-supplied credentials are present and blocked post-redirect payment initiation. Returned a terminal 403 for already-succeeded Stripe payments and added an index on SQLite expiry for faster cleanup. (by @BrendanRyan, [#297](https://github.com/tempoxyz/pympp/pull/297))
- Added funding currency detection for hash-based charge receipts by fetching the transaction via `eth_getTransactionByHash` and inspecting its call data. Introduced `_rpc_transaction_calls` and `_calls_funding_currency` helpers to normalize and classify payment routes (direct transfer or token swap), and refactored `_validate_hash` into `_validate_hash_and_sender` to also return the expected sender for the lookup. (by @BrendanRyan, [#333](https://github.com/tempoxyz/pympp/pull/333))
- Add the public `mpp.methods.tempo.attribution` module, exposing `TAG`, `ANONYMOUS`, `encode`, `decode`, `DecodedMemo`, `is_mpp_memo`, `verify_server`, and `verify_challenge_binding` so apps can identify MPP attribution memos on Tempo transfers and reconcile them with the server and Challenge they paid. (by @BrendanRyan, [#286](https://github.com/tempoxyz/pympp/pull/286))
- Added `funding_currency` field to `Receipt` to report the token actually debited to fund a payment. For Tempo pull-mode charges, this reflects the DEX swap input token when an auto-swap route is used, or the charge currency for direct transfers. Updated parsing, formatting, and the `Receipt.success()` factory method to support the new field. (by @BrendanRyan, [#315](https://github.com/tempoxyz/pympp/pull/315))
- Added `allowed_chain_ids` parameter to the `tempo()` factory and `TempoMethod` class, providing a client-side allowlist of chain IDs on which a charge may be paid. Challenges specifying a chain outside the allowlist are skipped during selection and rejected before signing; an empty sequence rejects all charges. (by @BrendanRyan, [#312](https://github.com/tempoxyz/pympp/pull/312))
- Added a required `store` parameter to `MachinePayments.create()` and `TempoPayments` to inject a shared atomic replay store, enabling Tempo charge intents to reject replayed transaction hashes across server replicas. Added validation that the provided store implements `put_if_absent` and updated tests to cover the new replay-protection behavior. (by @BrendanRyan, [#316](https://github.com/tempoxyz/pympp/pull/316))
- Added the `evm` payment method with EIP-3009 authorization support, enabling servers to charge USDC and other EIP-3009 tokens on Base, Celo, and other EVM chains. The method serves both native MPP clients and x402 v2 `exact` clients from a single endpoint, settling through an x402 facilitator or a custom settle hook. Added a new `pympp[evm]` optional extra and pre-defined assets for Base USDC, Base Sepolia USDC, Celo USDC, Celo USDT, and Celo Sepolia USDC. (by @BrendanRyan, [#320](https://github.com/tempoxyz/pympp/pull/320))
- Added support for additional payment receipt metadata fields (`external_id`, `subscription_id`, `funding_currency`, `extra`, and `extensions`) to `MCPReceipt`, with full round-trip serialization and propagation to/from the core `Receipt` type. Extensions are safely filtered to prevent overriding reserved receipt fields during serialization. (by @BrendanRyan, [#330](https://github.com/tempoxyz/pympp/pull/330))
- Added `request_amount` function to allow payment methods to control their wire amount representation via an optional `parse_amount` hook. Methods that define `parse_amount(amount: str) -> str` now own their wire format, while methods without the hook continue to use the existing `parse_units` decimal-to-base-units conversion. (by @BrendanRyan, [#322](https://github.com/tempoxyz/pympp/pull/322))

### Patch Changes

- Fixed challenge expiry enforcement to treat the exact expiry instant as expired by changing strict less-than comparisons (`<`) to less-than-or-equal (`<=`) across all expiry checks. Added a pre-broadcast expiry recheck in Tempo's `ChargeIntent` to prevent settling transactions whose challenges expired during sponsorship or simulation, and introduced a shared `_challenge_expired` helper. Added tests to cover both scenarios. (by @BrendanRyan, [#319](https://github.com/tempoxyz/pympp/pull/319))
- Signed all Tempo charge transactions with expiring nonces, matching the TypeScript SDK. Unsponsored charges previously used the sequential nonce from `eth_getTransactionCount(..., "pending")`, which raced under concurrent payments from one key and ignored a non-zero challenge `nonce_key`. `valid_before` is now capped at the whole second after the challenge expiry, so the transaction stays valid for as long as the challenge does. `FEE_PAYER_VALID_BEFORE_SECS` is deprecated in favor of `EXPIRING_NONCE_VALID_BEFORE_SECS`. Concurrent requests for the same charge challenge and signer now share one in-flight signing. (by @BrendanRyan, [#290](https://github.com/tempoxyz/pympp/pull/290))
- Fixed preservation of challenge `description` field through credential serialization and deserialization. The `description` is now included when converting a `Challenge` to a `ChallengeEcho`, when formatting and parsing authorization headers, and when converting `MCPCredential` to core credentials. (by @BrendanRyan, [#324](https://github.com/tempoxyz/pympp/pull/324))
- Fixed sponsored swap amount validation to constrain swap output tokens, amounts, and approvals during cosigning. Added checks ensuring the swap output token matches the payment currency, the output amount is positive and does not exceed the payment amount, and the approval amount matches the positive maximum swap input. (by @BrendanRyan, [#281](https://github.com/tempoxyz/pympp/pull/281))
- Fixed sponsored transaction validation to require at least 15 seconds of remaining validity before cosigning, ensuring enough time to simulate, broadcast, and include the transaction on-chain. (by @BrendanRyan, [#318](https://github.com/tempoxyz/pympp/pull/318))
- Fixed auth-param name parsing to be case-insensitive per RFC 9110 §11.2, normalizing parameter keys to lowercase before processing. Added tests to verify mixed-case and uppercase parameter names are handled correctly, and that duplicate detection works across different cases. (by @BrendanRyan, [#310](https://github.com/tempoxyz/pympp/pull/310))
- Fixed Stripe credential `externalId` binding so that the request-bound `externalId` is echoed in the credential payload (falling back to the configured value when absent). Added server-side validation that rejects credentials whose `externalId` does not match the route request's `externalId`, raising `InvalidChallengeError` before any Stripe API calls are made. (by @BrendanRyan, [#334](https://github.com/tempoxyz/pympp/pull/334))
- Fixed oversized `Authorization` header values being rejected before the `payment.failed` event could be emitted. Added early size check in `verify_or_challenge` that now routes oversized headers through the `fail` path, ensuring `payment.failed` hooks are triggered with a `MalformedCredentialError`. (by @BrendanRyan, [#308](https://github.com/tempoxyz/pympp/pull/308))
- Parallelized CI by splitting lint/type-check into its own job, added `pytest-xdist` for parallel test execution, and overlapped Docker image pulls with environment setup in the integration job. Also switched package builds to use `uv build` directly. (by @GeorgiosKonstantopoulos, [#303](https://github.com/tempoxyz/pympp/pull/303))
- Updated documentation and code comments to clarify external fee-payer service requirements and responsibilities. Added explicit guidance that external sponsors must independently authorize, validate, simulate, and enforce spending limits before releasing a broadcastable signature, since pympp cannot enforce an external sponsor's policy. (by @BrendanRyan, [#300](https://github.com/tempoxyz/pympp/pull/300))
- Fixed validation in `_encode_transfer_with_memo` to reject non-hex characters in memo values, preventing invalid calldata from being generated for `transferWithMemo` calls. (by @BrendanRyan, [#321](https://github.com/tempoxyz/pympp/pull/321))
- Raised the Authorization credential size limit from 16 KiB to 64 KiB, matching mppx, and applied the size check to the raw header before scheme extraction. Fixed rejections of valid credentials whose size exceeded the old limit due to echoing large challenge requests or `opaque` values. (by @BrendanRyan, [#307](https://github.com/tempoxyz/pympp/pull/307))
- Fixed canonicalization of secp256k1 recovery IDs in Tempo transactions before broadcast, ensuring replay keys and receipt hashes match the node's derived values. Added `_canonical_signature` and `_canonical_raw_transaction` helpers to normalize raw (0/1) recovery IDs to the 27/28 encoding accepted by Tempo nodes. (by @BrendanRyan, [#311](https://github.com/tempoxyz/pympp/pull/311))
- Fixed realm detection to ignore `HOST` and `HOSTNAME` environment variables, preventing container replicas from generating conflicting realm values that would cause credentials to be rejected across replicas. Added tests to verify `HOST`/`HOSTNAME` are ignored and that platform-specific variables (e.g. `RENDER_EXTERNAL_HOSTNAME`) take precedence correctly. (by @BrendanRyan, [#326](https://github.com/tempoxyz/pympp/pull/326))
- Reverted dict body digest to preserve JSON key insertion order instead of sorting keys, aligning behaviour with mppx's `JSON.stringify`. Updated tests to reflect and verify the new insertion-order semantics. (by @BrendanRyan, [#309](https://github.com/tempoxyz/pympp/pull/309))
- Fixed Tempo charge verification to perform a single receipt lookup after definitive broadcast RPC errors, since the node may have included the transaction before its reply failed. Extracted shared receipt verification logic into `_verify_recovered_receipt` and added `_lookup_broadcast_receipt` for the non-ambiguous error path. (by @BrendanRyan, [#317](https://github.com/tempoxyz/pympp/pull/317))
- Added optional `allowed_origins` to `Client` and `PaymentTransport` to reject automatic payments outside configured HTTP(S) origins before credential creation. Origin matching includes scheme and port and preserves arbitrary challenge realms. An empty list denies all payments; omitting the option preserves existing behavior. Use alongside method amount and recipient limits. (by @BrendanRyan, [#296](https://github.com/tempoxyz/pympp/pull/296))
- Tempo charge settlement now waits for the transaction receipt when a synchronous broadcast's outcome is unknown, i.e. the `eth_sendRawTransactionSync` request times out, loses its connection after it was sent, returns an HTTP 5xx, or the node reports the transaction as already pooled. Added a `confirmation_timeout` option to `ChargeIntent` (default 30 seconds, equivalent to mppx's `confirmationTimeoutMs`) that bounds the send and receipt polling together; the send may use at most two thirds of it and its share is passed to the node as the sync timeout. Polling also stops once the transaction's `valid_before` (plus 2 seconds) has passed, after one final receipt lookup so a transaction mined before expiry is still credited. Definitive rejections fail without a receipt lookup, a recovered receipt must match the submitted transaction hash, and when no receipt arrives in time an `InternalPaymentError` is raised with the original broadcast error (or a timeout error if the send never settled) as its cause. Added `paid_retry_timeout` to `PaymentTransport`, `Client` and `request()`, applied only to the paid retry so it can wait out the server's confirmation window: when unset, the inherited read timeout is raised to at least 35 seconds; an explicit value is used exactly, and `None` inherits the timeout unchanged. (by @BrendanRyan, [#289](https://github.com/tempoxyz/pympp/pull/289))
- Fixed replay claims in Redis and SQLite stores to persist independently of any configured TTL, ensuring that a successful `put_if_absent` claim remains protected until explicitly deleted. Added regression tests covering TTL expiry, store reopen, and global cleanup scenarios. (by @BrendanRyan, [#328](https://github.com/tempoxyz/pympp/pull/328))
- Wrapped `rlp.encode` results in `bytes()` calls in test assertions to fix Pyright type compatibility. (by @BrendanRyan, [#290](https://github.com/tempoxyz/pympp/pull/290))
- Fixed companion Transfer and TransferWithMemo events (emitted by TIP-20 for a single token movement) being counted as two separate transfers in split payment verification. Paired events are now deduplicated by token, sender, recipient, and amount before log matching, ensuring routed payments and multi-split receipts are validated correctly. (by @BrendanRyan, [#292](https://github.com/tempoxyz/pympp/pull/292))
- Fixed the client silently returning a 5xx response to a paid retry. `PaymentTransport` now emits `payment.failed` with a `PaymentOutcomeUnknownError` carrying the credential, so callers can reconcile a payment the server may have settled before failing; the response is still returned and never retried. `PaymentOutcomeUnknownError` gains a `transaction_hash` attribute, populated for unsponsored Tempo charges. Before failure hooks run, the 5xx body is buffered up to 64 KiB within 2 seconds so its connection is released; a cut-off body sets `response.extensions["mpp.body_truncated"]`, and a cut-off compressed body is dropped. Cancelling the request while failure hooks run raises `PaymentOutcomeUnknownError` instead of losing the outcome. (by @BrendanRyan, [#288](https://github.com/tempoxyz/pympp/pull/288))
- Preserve the original signed transaction when reconciling sponsored charges across fee-token or sponsor-key changes. Claim recovery records atomically and retain replay protection when confirmed-payment cleanup is cancelled.
- Expire temporary recovery records after the authenticated challenge and transaction inclusion deadlines in the built-in stores without extending retention on retries.
- Redis-backed sponsored recovery now requires Redis server 6.2 or later for atomic absolute expiry. (by @BrendanRyan, [#323](https://github.com/tempoxyz/pympp/pull/323))
- Tempo `ChargeIntent` now logs a one-time (per process) warning when no replay store is configured and it falls back to an in-memory store. Replay protection backed by that store only covers the current process, so multi-worker, multi-replica, or restarting deployments should pass a shared store (e.g. `RedisStore`) via `Mpp.create(store=...)` or `ChargeIntent(store=...)`. (by @BrendanRyan, [#284](https://github.com/tempoxyz/pympp/pull/284))
- Reject zero-amount Tempo charge challenges from an HTTP host other than the challenge realm before signing a transaction. This can affect SDK servers whose default realm is an app name or `localhost`; clients can explicitly pin that realm to its HTTP origin with `trusted_tempo_realms`. MCP clients, which have no HTTP host, require an explicit trusted realm before signing a zero-amount Tempo charge. (by @DerekCofausper, [#306](https://github.com/tempoxyz/pympp/pull/306))
- Forward `meta` through direct `Mpp.charge()` and `Mpp.pay()` verification. HTTP framework scope now includes the request method and preserves configured `_mppx_scope` under `custom` alongside actual framework fields, preventing configured scope from disabling route binding.
- Server-issued challenges include a random HMAC-bound `_mpp_nonce` in opaque metadata even when expiry is fixed. The metadata key is reserved; direct and composed verification preserve application metadata checks. Previously issued nonce-free challenges remain valid only when all other bindings match; low-level `Challenge.create()` remains deterministic. Outstanding HTTP credentials without method binding must obtain a fresh challenge after upgrading.
- Challenge uniqueness does not authenticate the presenter of a stolen complete credential. Bind trusted authenticated account/session context in `meta` when identity matters, and enforce application authorization. A user-supplied payer address is not authentication. Use a shared atomic replay store across processes and replicas.
- This release requires draining payment traffic before an atomic rollout, or version-sticky issuance and retries until outstanding challenges expire. `unique_challenges=False` disables only nonce issuance: it does not preserve old HTTP method scope, custom scope representation, or previously dropped direct metadata. Mixed versions can reject settled hash payments and cause duplicate payment. Nonce-only staging is safe only when every other binding already matches, and retains collision risk during that phase.
- Lifecycle APIs normalize issuance metadata, legacy empty metadata remains accepted, and transient verification errors preserve the authenticated challenge for credential reuse. Invalid-payload errors still issue fresh challenges. Malformed opaque values are rejected by composed verification. Both mapping and scalar custom scopes are preserved in full under `custom`, preventing framework field names from silently discarding application bindings. (by @BrendanRyan, [#305](https://github.com/tempoxyz/pympp/pull/305))
- Fixed a security vulnerability where a split-charge payment leg carrying an MPP attribution memo bound to a different challenge or realm could be used to authorize unintended charges. Now any MPP memo found in matched transfer logs must be bound to the current challenge and realm, or a `CredentialReplayedError` is raised; plain transfers and non-MPP memos remain allowed. (by @BrendanRyan, [#313](https://github.com/tempoxyz/pympp/pull/313))
- Fixed split memos using the MPP attribution format are now rejected before challenge issuance and before client payment, so a fixed split leg can't also pay another challenge. Servers check every Tempo charge issuance path (`Mpp`, `verify_or_challenge`, the `pay` decorator and MCP `create_challenge`), and clients skip such offers during challenge selection. Removed the `fixed` exemption from MPP memo binding checks, so every matched transfer carrying an MPP attribution memo must be bound to the current challenge and realm, matching mppx. Credentials for outstanding challenges with fixed MPP memos fail with `CredentialReplayedError`. (by @BrendanRyan, [#325](https://github.com/tempoxyz/pympp/pull/325))
- Fixed external fee payer sponsor token validation to respect the configured `allowed_fee_tokens` allowlist. Added `_transaction_fee_token` helper to extract the fee token from a signed Tempo transaction and updated `ChargeIntent` to reject sponsored transactions whose fee token is not in the configured allowlist. (by @BrendanRyan, [#314](https://github.com/tempoxyz/pympp/pull/314))
- Preserved the original signed transaction (instead of just the fee token) in the broadcast recovery record, ensuring retries reuse the same sponsored envelope across fee-token or sponsor-key changes. Claimed recovery records atomically using `put_if_absent` and retained replay protection when confirmed-payment cleanup is cancelled. (by @BrendanRyan, [#323](https://github.com/tempoxyz/pympp/pull/323))
- Replaced bare `assert` statements with explicit `ValueError` exceptions in keychain signature validation and `VerifiableWrappedIntent`, providing clearer error messages for invalid `msg_hash` length, malformed `root_account` addresses, and unexpected intent types. Added corresponding tests to cover the new validation paths. (by @BrendanRyan, [#331](https://github.com/tempoxyz/pympp/pull/331))
- Added chain ID verification to Tempo charge settlement. The RPC endpoint's reported chain is now validated against the charge request's advertised chain ID for hash credentials, and serialized transaction payloads are checked to ensure their embedded chain ID matches the charge before processing. (by @ParvAhuja, [7752131](https://github.com/tempoxyz/pympp/commit/7752131))
- Fixed payment method ID parsing to accept the extended charset used by mppx, allowing digits, colons, underscores, and hyphens after a leading lowercase letter (e.g. `tempo-v2`, `vendor:method`, `x402`). Updated tests to reflect the new valid and invalid method ID sets. (by @BrendanRyan, [#327](https://github.com/tempoxyz/pympp/pull/327))

## 0.14.0 (2026-10-12)

### Minor Changes

- Released v0.13.0. Added ordered `currencies` configuration to the Tempo method, enabling servers to accept OUSD first by default on mainnet and Moderato, with improved local fee payer token selection logic and new `OUSD` constant and `default_currencies_for_chain()` helper. Updated the PyJWT pin to 2.15.1 to include upstream security fixes. (by @tempo-github-sts[bot], [#266](https://github.com/tempoxyz/pympp/pull/266))

### Patch Changes

- Stopped requesting cached relay receipts during payment authorization by removing idempotency key headers from broadcast requests. Reused credentials are rejected by relay replay protection, so uncertain outcomes now require separate recovery before executing protected operations. (by @BrendanRyan, [#280](https://github.com/tempoxyz/pympp/pull/280))
- Upgraded `urllib3` dependency from `2.7.0` to `2.8.0` across `tempo`, `stripe`, and `dev` dependency groups. (by @DerekCofausper, [#274](https://github.com/tempoxyz/pympp/pull/274))
- Rejected locally sponsored authorization-bearing transactions before signing when their authorization fields cannot be simulated. (by @BrendanRyan, [#275](https://github.com/tempoxyz/pympp/pull/275))
- Fixed cancelled paid MCP retries to report unknown payment outcomes on both asyncio and Trio, preventing callers from blindly retrying a payment that may have settled. (by @ParvAhuja, [#277](https://github.com/tempoxyz/pympp/pull/277))
- Rejected malformed Unicode in decoded payment headers before verification, returning ordinary parse failures instead of UTF-8 encoding exceptions. Added tests covering lone surrogates in credential fields, nested payloads, and valid supplementary Unicode. (by @BrendanRyan, [#279](https://github.com/tempoxyz/pympp/pull/279))
- Preserved streaming bodies for unmatched 402 responses. Released matched response streams before credential callbacks, closed owned responses on cancellation, and preserved primary errors when cleanup failed. Matched challenges rejected during credential creation now return a readable empty 402 response after their original body has been discarded. (by @BrendanRyan, [#276](https://github.com/tempoxyz/pympp/pull/276))

## 0.13.0 (2026-09-30)

### Minor Changes

- Add ordered `currencies` configuration to the Tempo method. Servers now accept OUSD then USDC.e on Tempo mainnet and OUSD then pathUSD on Moderato by default, issuing one charge Challenge per accepted currency in order; other chains keep their single default currency. An explicit `currencies` list replaces the defaults, and the singular `currency` option, now deprecated for servers, still restricts acceptance to that one currency. Per-request `currency` overrides still issue a single Challenge. Local fee payers no longer pay gas in the charge currency: they use the new `fee_token` option, or else the first token in `allowed_fee_tokens` (default: `fee_tokens_for_chain()`, pathUSD then USDC.e on mainnet) that covers the transaction gas budget, falling back to the first allowed token, so sponsored OUSD charges pay fees in pathUSD or USDC.e. A configured fee token outside the allowed list is rejected. Hosted fee payer URLs are unchanged. Add the `OUSD` constant and `default_currencies_for_chain()`. `default_currency_for_chain()`, fee tokens, and fee payer policies are unchanged, and Stripe's Tempo rail keeps its single USDC.e or pathUSD currency.
- Unsponsored OUSD charges select a funded supported gas token independently of the payment currency. Sponsor token selection skips insufficient dust balances and rounds the maximum gas budget up to microdollars.
- Update the PyJWT pin to 2.15.1 in the Tempo, Stripe, and MCP extras to include upstream security fixes. (by @DerekCofausper, [#265](https://github.com/tempoxyz/pympp/pull/265))

## 0.12.0 (2026-09-26)

### Minor Changes

- Removed custom primary Tempo charge memos. The `memo` charge option and `MethodDetails.memo` field have been removed; clients now always generate attribution memos bound to the challenge and realm, and servers always verify that binding. Split-specific memos remain supported. (by @DerekCofausper, [#251](https://github.com/tempoxyz/pympp/pull/251))
- Remove custom primary Tempo charge memos. Clients always generate attribution memos bound to the challenge and realm, and servers always verify that binding. Remove the `memo` charge option and `MethodDetails.memo`; split-specific memos remain supported. (by @DerekCofausper, [#251](https://github.com/tempoxyz/pympp/pull/251))
- Added `extensions` field to `Receipt` to capture and preserve method-specific top-level fields (e.g. Tempo-specific fields like `challengeId`, `originTxHash`) during parsing and round-tripping of Payment-Receipt headers. (by @mpp-agricola[bot], [#239](https://github.com/tempoxyz/pympp/pull/239))

### Patch Changes

- Fixed Unicode handling in challenge auth-params by encoding non-Latin-1 characters as UTF-16 escapes during serialization and decoding those escapes (including surrogate pairs) during parsing. (by @BrendanRyan, [#256](https://github.com/tempoxyz/pympp/pull/256))
- Added a machine-payment metadata field to every Stripe PaymentIntent created by pympp. (by @bensandler-stripe, [#233](https://github.com/tempoxyz/pympp/pull/233))
- Fixed Stripe idempotent replay detection to reject replayed payments instead of accepting them. Updated both SDK client and raw HTTP paths to raise `VerificationFailedError` when a cached idempotent response is detected via the `Idempotent-Replayed` header. (by @BrendanRyan, [#246](https://github.com/tempoxyz/pympp/pull/246))
- Floor recorded Stripe crypto PaymentIntent amounts to whole cents so fractional-cent on-chain payments are not rounded up. Continue skipping amounts below one cent. (by @DerekCofausper, [#252](https://github.com/tempoxyz/pympp/pull/252))
- Added request-scoped Stripe PaymentIntent options for SPT and Stripe-recorded Tempo payments. (by @staubman-stripe, [#249](https://github.com/tempoxyz/pympp/pull/249))
- Rejected reused Tempo transaction credentials and enabled in-memory replay protection by default. Configure a shared persistent store for deployments with multiple replicas or restarts.
- Bounded the default replay store to 10,000 entries without evicting used hashes, and released reservations after inconclusive receipt lookups so payments can be retried safely. (by @BrendanRyan, [#248](https://github.com/tempoxyz/pympp/pull/248))
- Added a small SPT/Tempo Stripe facade with minimum-aware offers and pinned, attributed Stripe requests, made `spt()` the preferred SPT factory, and deprecated the `stripe()` compatibility name. (by @bensandler-stripe, [#236](https://github.com/tempoxyz/pympp/pull/236))

## 0.11.0 (2026-08-28)

### Minor Changes

- Added a `VerifiableIntent` protocol with separate `validate` and `broadcast` hooks plus bound `Mpp.validate_credential()` and `Mpp.broadcast_credential()` APIs, introduced a `Relay` adapter that delegates Tempo charge validation and finalization to the Tempo API relay (surfacing only safe machine-readable error codes and retryable 402 challenges on decline), and added a runnable `charge-relay` FastAPI example with a payer client. Relay idempotency keys use the `pympp_` namespace, existing Stripe idempotency behavior remains unchanged, and Python validation details use snake_case. (by @ParvAhuja, [#204](https://github.com/tempoxyz/pympp/pull/204))
- Added configurable `max_payment_retries` parameter to `PaymentTransport` and `Client`, allowing callers to override the default retry limit of 3 instead of relying on a hardcoded constant. (by @mpp-agricola[bot], [#223](https://github.com/tempoxyz/pympp/pull/223))

### Patch Changes

- Fixed currency validation during challenge matching by introducing a `_method_accepts_currency` helper that enforces case-insensitive currency comparison when a method has a configured currency constraint. Applied the check in both `PaymentRuntime` and `McpClient` challenge matching and credential creation paths. (by @DerekCofausper, [#232](https://github.com/tempoxyz/pympp/pull/232))
- Added MACH as a supported Tempo charge currency and selected a supported stablecoin with enough balance to cover unsponsored MACH transaction fees. (by @ParvAhuja, [#237](https://github.com/tempoxyz/pympp/pull/237))
- Fixed payment challenge request and opaque serialization to use RFC 8785 JSON Canonicalization Scheme (JCS) via the `rfc8785` library, replacing ad-hoc `json.dumps` calls across HTTP and MCP transports. This ensures challenge IDs are reproducible from the exact bytes emitted on the wire, including non-ASCII characters and JCS number formatting. (by @BrendanRyan, [#235](https://github.com/tempoxyz/pympp/pull/235))
- Fixed initial requests to advertise supported payment methods via the `Accept-Payment` header, derived from the configured payment methods and their intents. Existing `Accept-Payment` headers are preserved when explicitly set by the caller. (by @mpp-agricola[bot], [#225](https://github.com/tempoxyz/pympp/pull/225))
- Fixed `verify_or_challenge` raising `TypeError` when a challenge carried a timezone-naive `expires` value. A naive timestamp parsed successfully but could not be compared to an aware `now`, surfacing as a server error instead of a fail-closed rejection; it is now rejected like any other invalid `expires`. (by @BrendanRyan, [#234](https://github.com/tempoxyz/pympp/pull/234))
- Reverted early termination on repeated actionable challenges, allowing the payment transport to retry payment even when the same challenge ID is received multiple times. (by @mpp-agricola[bot], [#224](https://github.com/tempoxyz/pympp/pull/224))
- Changed Stripe PaymentIntent and Tempo relay idempotency keys to use the SDK-independent `mpp_` prefix while preserving their existing suffix construction. (by @ParvAhuja, [#220](https://github.com/tempoxyz/pympp/pull/220))
- Added a `requires_auth` server option that uses `Payment-Authorization` for Payment credentials so `Authorization` remains available for application authentication. (by @RyanAubrey, [#230](https://github.com/tempoxyz/pympp/pull/230))
- Used the bootstrapped Tempo localnet image for reproducible integration tests, replacing the dynamic `latest` tag pull-and-cache approach with a pinned `tempo-localnet` image digest. Removed the dev-key-based account funding fallback in favour of exclusively using the localnet faucet via `tempo_fundAddress`. (by @BrendanRyan, [#226](https://github.com/tempoxyz/pympp/pull/226))
- Fixed challenge selection to match on both method name and intent, preventing methods from being incorrectly matched to challenges with unsupported intents. Added `intents` property to the `Method` protocol to declare which payment intents each method supports. (by @mpp-agricola[bot], [#216](https://github.com/tempoxyz/pympp/pull/216))

## 0.10.1 (2026-08-09)

### Patch Changes

- Preserved request details across paid retries and rejected payment challenges reached through cross-origin redirects. (by @mpp-agricola[bot], [#214](https://github.com/tempoxyz/pympp/pull/214))
- Fixed handling of fresh 402 payment challenges returned after a paid retry, enabling clients to recover from failed verification and complete multi-round payment flows. Introduced a retry loop with a maximum attempt limit to support these sequential challenge-response exchanges. (by @mpp-agricola[bot], [#214](https://github.com/tempoxyz/pympp/pull/214))

## 0.10.0 (2026-08-03)

### Minor Changes

- Added a transport-neutral `PaymentRuntime` class that provides reusable primitives for matching payment challenges and creating credentials without depending on HTTPX. Refactored `PaymentTransport` and `Client` to accept either a `methods` list or a pre-built `runtime` instance, and consolidated the `Method` protocol into `mpp.runtime`. (by @ParvAhuja, [#202](https://github.com/tempoxyz/pympp/pull/202))
- Add `hint` field to `PaymentError` problem details. `PaymentRequiredError`, `MalformedCredentialError`, and `PaymentMethodUnsupportedError` now include a default hint pointing users to wallet documentation. (by @ParvAhuja, [#202](https://github.com/tempoxyz/pympp/pull/202))
- Improved HTTP challenge parsing to correctly split merged `WWW-Authenticate` headers with quoted commas, added pass-through support for streaming request bodies on ordinary and unrelated 402 responses, and introduced `PaymentOutcomeUnknownError` (consolidated from the MCP client into core) to surface explicit errors when a paid retry outcome is uncertain due to network failures or task cancellation. (by @ParvAhuja, [#202](https://github.com/tempoxyz/pympp/pull/202))

### Patch Changes

- Added Python 3.14 to the list of declared supported versions in package classifiers and added Python 3.11 to the CI test matrix. (by @ParvAhuja, [#202](https://github.com/tempoxyz/pympp/pull/202))
- Preserved MCP challenge metadata when converting MCP challenges to core payment challenges. (by @ParvAhuja, [#202](https://github.com/tempoxyz/pympp/pull/202))
- Prevent the optional MCP SDK from resolving to incompatible 2.x releases. (by @ParvAhuja, [#202](https://github.com/tempoxyz/pympp/pull/202))
- Handle multipart (`files=`) and streaming bodies on paid 402 retry. Multipart bodies are buffered and replayed identically; async generator bodies raise `PaymentError` before any I/O. (by @ParvAhuja, [#202](https://github.com/tempoxyz/pympp/pull/202))
- Preserve `subscriptionId` when parsing and formatting payment receipts. (by @ParvAhuja, [#202](https://github.com/tempoxyz/pympp/pull/202))
- Fixed MCP payment error detection to support the current MCP SDK's `McpError` shape, where error code and data are nested under an `error` attribute rather than directly on the exception. Added helper functions `_error_code` and `_error_data` to extract these fields from both error shapes. (by @ParvAhuja, [#202](https://github.com/tempoxyz/pympp/pull/202))

## 0.9.1 (2026-07-01)

### Patch Changes

- Fixed rejection of ABI-encoded calldata with trailing padding bytes in Tempo transfer, approve, and swap calls. Added exact-length validation constants and updated `_match_single_transfer_calldata`, `_match_transfer_calldata`, and `_validate_call_scope` to reject any calldata that does not match the expected byte length precisely. (by @BrendanRyan, [#160](https://github.com/tempoxyz/pympp/pull/160))

## 0.9.0 (2026-06-23)

### Minor Changes

- Validate the credential `source` on the Tempo hash-credential verification path. The server now parses the `did:pkh:eip155` source before reserving the transaction hash, requires TIP-20 transfers to originate from the declared source address (falling back to the receipt sender when no source is provided), and rejects malformed or chain-mismatched sources with a uniform error. Adds a `validate_sender` callback (with `SenderValidation` / `ValidateSender`) to `ChargeIntent` to authorize smart-account / relayer flows where the on-chain transfer sender differs from the declared source. (by @stevencartavia, [#154](https://github.com/tempoxyz/pympp/pull/154))
- Sponsored (fee-payer) charges now dry-run the co-signed transaction via `tempo_simulateV1` before broadcasting. If the transaction would revert on-chain, the sponsor rejects it instead of paying gas for a failing transaction. The check fails closed: if the simulation RPC is unavailable, the charge is rejected. (by @stevencartavia, [#154](https://github.com/tempoxyz/pympp/pull/154))

### Patch Changes

- Preserve all sender-signed fields when decoding and re-signing fee-payer (0x78) envelopes. Two fields that are part of the sender's signing hash were being lost when the fee payer reconstructed the transaction to cosign it, causing valid transactions to be rejected ("Sender address does not match recovered signer") or mis-attributed:
- **`keyAuthorization`**: the decoder rebuilt it from only `chain_id`, `key_type`, `key_id`, and `expiry`, dropping `limits` and the T6 (TIP-1049) `allowed_calls`, `witness`, `is_admin`, and `account` fields. It now round-trips the authorization RLP verbatim (decode and encode), so it works for both legacy and T6 authorizations — including non-secp256k1 root signatures — without requiring a T6-aware `pytempo`.
- **`tempo_authorization_list`**: was dropped entirely during cosigning; it is now carried through.
- Access-key (keychain) and other non-secp256k1 sender signatures, which a fee payer cannot verify offline, are now rejected with a clear error instead of an opaque ECDSA recovery failure, and the envelope decoder fails closed on unexpected field counts.
- Pre-broadcast simulation (`tempo_simulateV1`) is skipped for locally co-signed transactions that carry a `keyAuthorization` or a non-empty `tempo_authorization_list`. These fields are preserved verbatim as opaque RLP for the broadcast transaction but cannot yet be faithfully re-serialized into the simulation JSON (`keyAuthorization` / `aaAuthorizationList`), so the transaction is broadcast without the extra revert check rather than simulated as a different transaction. (by @stevencartavia, [#154](https://github.com/tempoxyz/pympp/pull/154))

## 0.8.2 (2026-06-02)

### Patch Changes

- Hardened Tempo transaction credential verification by enforcing challenge-bound attribution memos and reserving transaction hashes before broadcast to avoid duplicate rebroadcasts. (by @EmmaJamieson-Hoare, [#144](https://github.com/tempoxyz/pympp/pull/144))

## 0.8.1 (2026-06-01)

### Patch Changes

- Added strict validation for payment method IDs, requiring them to match `1*LOWERALPHA` (lowercase letters only). Updated `Receipt` default method from empty string to `"tempo"` and fixed test fixtures to use valid method IDs. (by @EmmaJamieson-Hoare, [#142](https://github.com/tempoxyz/pympp/pull/142))

## 0.8.0 (2026-05-16)

### Minor Changes

- Added client and server payment lifecycle hooks (`EventDispatcher`, `PaymentEvent`) for observing challenge selection, credential creation, payment responses, successes, and failures. Both `PaymentTransport`/`Client` and `Mpp`/`pay` now expose typed `on_*` registration methods with unsubscribe callbacks. (by @BrendanRyan, [#140](https://github.com/tempoxyz/pympp/pull/140))

## 0.7.0 (2026-05-01)

### Minor Changes

- Added fee payer policy enforcement for sponsored Tempo transactions, validating gas limits, fee caps, total fee budgets, validity windows, and access lists against per-chain policy defaults. Added call pattern validation to restrict sponsored transactions to approved selectors (transfers, and optionally an approve+swap prefix via the stablecoin DEX). (by @BrendanRyan, [#135](https://github.com/tempoxyz/pympp/pull/135))

### Patch Changes

- Fixed client chain policy enforcement to reject challenges that attempt to switch the client to a different chain. Clients pinned to a chain (via `chain_id` or `rpc_url`) now raise a `ValueError` immediately instead of silently following the challenge's `chainId`. (by @BrendanRyan, [#135](https://github.com/tempoxyz/pympp/pull/135))

## 0.6.3 (2026-04-22)

### Patch Changes

- Allowed Tempo pull-mode validation to accept client attribution memos in both preflight calldata checks and split receipt matching while still rejecting truncated `transferWithMemo` calldata. (by @BrendanRyan, [#130](https://github.com/tempoxyz/pympp/pull/130))

## 0.6.2 (2026-04-19)

### Patch Changes

- Defaulted `chain_id` to 4217 (mainnet) in the `tempo()` function, removing the need to pass it explicitly. Removed the hardcoded testnet fee payer URL fallback, requiring explicit fee payer configuration on mainnet. Updated tests and docs accordingly. (by @BrendanRyan, [#127](https://github.com/tempoxyz/pympp/pull/127))
- Defaulted `chain_id` to 4217 (mainnet) in the `tempo()` function, removing the need to pass it explicitly. Updated docs and example code accordingly. (by @BrendanRyan, [#127](https://github.com/tempoxyz/pympp/pull/127))
- Fixed `decode_fee_payer_envelope` to return a `SignedKeyAuthorization` object instead of raw RLP bytes when a key authorization is present in the fee payer envelope. (by @BrendanRyan, [#127](https://github.com/tempoxyz/pympp/pull/127))

## 0.6.1 (2026-04-09)

### Patch Changes

- Cached Tempo chain IDs per RPC URL to avoid redundant `eth_chainId` calls. Also parallelized `eth_getTransactionCount` and `eth_gasPrice` fetches using `asyncio.gather`. (by @BrendanRyan, [#115](https://github.com/tempoxyz/pympp/pull/115))
- Replaced `eth_sendRawTransaction` + polling loop with `eth_sendRawTransactionSync` in Tempo's verify flow, eliminating the separate receipt polling step and extracting the transaction hash directly from the receipt response. (by @BrendanRyan, [#115](https://github.com/tempoxyz/pympp/pull/115))

## 0.6.0 (2026-04-07)

### Minor Changes

- Added split payments support for Tempo charges, allowing a single charge to be split across multiple recipients. Port of [mpp-rs PR #180](https://github.com/tempoxyz/mpp-rs/pull/180). (by @BrendanRyan, [#104](https://github.com/tempoxyz/pympp/pull/104))
- Added Stripe payment method (`mpp.methods.stripe`) supporting the Shared Payment Token (SPT) flow for HTTP 402 authentication. Includes client-side `StripeMethod` and `stripe()` factory, server-side `ChargeIntent` for PaymentIntent verification via Stripe SDK or raw HTTP, Pydantic schemas, and a `stripe` optional dependency group. (by @BrendanRyan, [#104](https://github.com/tempoxyz/pympp/pull/104))
- Added split payments support for Tempo charges, allowing a single charge to be split across multiple recipients. Port of [mpp-rs PR #180](https://github.com/tempoxyz/mpp-rs/pull/180). (by @BrendanRyan, [#104](https://github.com/tempoxyz/pympp/pull/104))

## 0.5.4 (2026-04-03)

### Patch Changes

- Fixed Tempo attribution memos to be deterministically bound to challenge IDs using a keccak256-derived nonce instead of random bytes. Added `verify_challenge_binding` to enforce that verified payments carry a memo matching the specific challenge being redeemed. (by @BrendanRyan, [#111](https://github.com/tempoxyz/pympp/pull/111))

## 0.5.3 (2026-04-01)

### Patch Changes

- Defaulted `chain_id` to 4217 (mainnet) in the `tempo()` function, removing the need to pass it explicitly. Updated docs and example code accordingly. (by @BrendanRyan, [#108](https://github.com/tempoxyz/pympp/pull/108))
- Added Python 3.11 support by lowering the `requires-python` constraint from `>=3.12` to `>=3.11`, updating tooling targets accordingly, and replacing PEP 695 generic syntax with `TypeVar` for compatibility. (by @BrendanRyan, [#108](https://github.com/tempoxyz/pympp/pull/108))

## 0.5.2 (2026-04-01)

### Patch Changes

- Fixed optional dependency handling by converting eager imports in `mpp.extensions.mcp` and `mpp.methods.tempo` to lazy `__getattr__`-based loading, so importing these modules without their extras installed no longer raises `ImportError` at import time. Added clear install hint messages when optional attrs are accessed without the required extras, and added `eth-account`, `eth-hash`, `attrs`, and `rlp` as declared dependencies for the `[tempo]` extra. (by @BrendanRyan, [#105](https://github.com/tempoxyz/pympp/pull/105))

## 0.5.0 (2026-03-30)

### Minor Changes

- Added access key signing support for Tempo transactions. When `root_account` is set, nonce and gas estimation now use the root account (smart wallet) address, transactions are signed via `sign_tx_access_key`, and the credential source reflects the root account rather than the access key address. (by @BrendanRyan, [#103](https://github.com/tempoxyz/pympp/pull/103))
- Added `RedisStore` and `SQLiteStore` backends to `mpp.stores` for replay protection, with optional extras (`pympp[redis]`, `pympp[sqlite]`). Added `store` parameter to `Mpp.__init__` and `Mpp.create()` that automatically wires the store into intents supporting replay protection. (by @BrendanRyan, [#103](https://github.com/tempoxyz/pympp/pull/103))

### Patch Changes

- Raised test coverage by adding tests for edge cases across charge, parsing, server, and store modules, and updated CI to generate and upload XML/HTML coverage reports for Python 3.12. (by @BrendanRyan, [#103](https://github.com/tempoxyz/pympp/pull/103))
- Fixed fail-closed expiry enforcement in `ChargeIntent.verify`: requests with a missing `expires` challenge parameter are now rejected instead of silently allowed through. (by @BrendanRyan, [#103](https://github.com/tempoxyz/pympp/pull/103))

## 0.4.2 (2026-03-20)

### Patch Changes

- Added atomic `put_if_absent` method to `Store` protocol and `MemoryStore`, replacing the racy `get()`/`put()` pattern for charge replay protection. Normalized transaction hashes to lowercase before dedup to prevent mixed-case bypasses. (by @BrendanRyan, [#91](https://github.com/tempoxyz/pympp/pull/91))

## 0.4.1 (2026-03-18)

### Patch Changes

- Updated the testnet escrow contract address to `0xe1c4d3dce17bc111181ddf716f75bae49e61a336`. (by @BrendanRyan, [#90](https://github.com/tempoxyz/pympp/pull/90))
- Updated `examples/api-server/README.md` to replace references to the external `purl` tool with the `pympp` client (`python -m mpp.fetch`) and corrected the `secret_key` documentation to reflect that it is read from the `MPP_SECRET_KEY` env var rather than auto-generated. (by @BrendanRyan, [#90](https://github.com/tempoxyz/pympp/pull/90))
- Added a pluggable `Store` interface and `MemoryStore` implementation for transaction hash replay protection in `ChargeIntent`. When a store is provided, verified tx hashes are recorded and subsequent attempts to reuse the same hash are rejected with a `VerificationError`. (by @BrendanRyan, [#90](https://github.com/tempoxyz/pympp/pull/90))
- Updated mainnet escrow contract address to `0x33b901018174DDabE4841042ab76ba85D4e24f25`. (by @BrendanRyan, [#90](https://github.com/tempoxyz/pympp/pull/90))
- Raised `DEFAULT_GAS_LIMIT` from 100,000 to 1,000,000 for Tempo AA (type-0x76) transactions to account for their higher intrinsic gas cost (~270k for a single TIP-20 transfer). (by @BrendanRyan, [#90](https://github.com/tempoxyz/pympp/pull/90))

## 0.4.0 (2026-03-06)

### Minor Changes

- Require explicit server secret key — remove implicit `.env` auto-generation/persistence. `MPP_SECRET_KEY` must be set in the environment or `secret_key` passed explicitly; whitespace-only values are rejected. Preserves `__wrapped__` on payment decorators. Aligns pympp with mpp-rs and mppx behavior. (by @BrendanRyan, [#81](https://github.com/tempoxyz/pympp/pull/81))
- Consolidated `expires` from the request body into the challenge-level `expires` auth-param exclusively. Removed `expires` as a field from `ChargeRequest` schema and updated all server, intent, and test code to read expiry from `credential.challenge.expires` instead. (by @BrendanRyan, [#81](https://github.com/tempoxyz/pympp/pull/81))
- Added `digest` and `opaque` fields to `MCPChallenge` for extended challenge metadata propagation. Fixed deterministic body digest computation by adding `sort_keys=True` to JSON serialization, and corrected ISO 8601 timestamp formatting. Added cross-realm attack prevention by validating echoed challenge fields (`realm`, `method`, `intent`) against server-expected values in both HTTP and MCP transports. (by @BrendanRyan, [#81](https://github.com/tempoxyz/pympp/pull/81))

### Patch Changes

- Applied `transform_request` method hook in `Mpp.charge` and `Mpp.pay` helpers, ensuring the method's request transform is called before verification. Added tests covering both helpers. (by @BrendanRyan, [#81](https://github.com/tempoxyz/pympp/pull/81))
- Updated documentation URLs from `machinepayments.dev` to `mpp.dev`, updated the IETF draft reference link, removed the `currency` parameter from the README example, updated the example API endpoint, and updated the package description in `pyproject.toml`. (by @BrendanRyan, [#81](https://github.com/tempoxyz/pympp/pull/81))
- Added server-side expiry enforcement to reject replayed credentials after their challenge has expired. (by @BrendanRyan, [#81](https://github.com/tempoxyz/pympp/pull/81))

## 0.3.0 (2026-02-23)

### Minor Changes

- Added extensive test coverage for memo-based transfers, including unit tests for `_match_transfer_calldata` and `_verify_transfer_logs` with memo fields, integration tests for end-to-end charge flows with server-specified memos, and new test modules for body digest computation, error types, expires helpers, and keychain signature handling. (by @BrendanRyan, [#70](https://github.com/tempoxyz/pympp/pull/70))
- Added 0x78 fee payer envelope encoding/decoding module with `encode_fee_payer_envelope` and `decode_fee_payer_envelope` functions. Updated `ChargeIntent._cosign_as_fee_payer` to use the new 0x78 wire format instead of 0x76, including sender address verification against the recovered signer. Exported `USDC`, `PATH_USD`, and `default_currency_for_chain` from the tempo package public API. (by @BrendanRyan, [#70](https://github.com/tempoxyz/pympp/pull/70))
- Added chain-specific default currency selection: mainnet now defaults to USDC and testnet defaults to pathUSD. Exported `USDC`, `PATH_USD`, and `default_currency_for_chain` from the tempo package public API. Updated tests to reflect the new default currency behavior. (by @BrendanRyan, [#70](https://github.com/tempoxyz/pympp/pull/70))

### Patch Changes

- Added pyright, build, and twine as dev dependencies. Improved CI pipeline with separate lint, test, and package jobs, concurrency cancellation, coverage enforcement, and package validation. Fixed pyright type errors with `type: ignore` annotations and refactored `ChargeIntent` to use a `_get_rpc_url()` helper to safely unwrap the optional RPC URL. (by @BrendanRyan, [#70](https://github.com/tempoxyz/pympp/pull/70))

## 0.2.0 (2026-02-20)

### Minor Changes

- Added `opaque`/`meta` field support for server-defined correlation data in challenges. The `meta` parameter on `Challenge.create()` and `verify_or_challenge()` stores arbitrary string key-value pairs as an HMAC-bound `opaque` field, included in challenge IDs and serialized in `WWW-Authenticate` and `Authorization` headers. (by @BrendanRyan, [#68](https://github.com/tempoxyz/pympp/pull/68))
- Added full fee payer support to the Tempo method, allowing servers to co-sign sponsored transactions locally using a configured `fee_payer` account instead of forwarding to an external service. Updated the `tempo()` factory and `ChargeIntent` to propagate the fee payer account, and introduced expiring nonce logic for replay protection on sponsored transactions. (by @BrendanRyan, [#68](https://github.com/tempoxyz/pympp/pull/68))
- Added chain-specific default currency selection: mainnet now defaults to USDC and testnet defaults to pathUSD. Exported `USDC`, `PATH_USD`, and `default_currency_for_chain` from the tempo package public API. Updated tests to reflect the new default currency behavior. (by @BrendanRyan, [#68](https://github.com/tempoxyz/pympp/pull/68))

### Patch Changes

- Reordered `_REALM_ENV_VARS` list alphabetically and added `FLY_APP_NAME`, `HEROKU_APP_NAME`, and `WEBSITE_HOSTNAME` environment variables for realm detection. (by @BrendanRyan, [#68](https://github.com/tempoxyz/pympp/pull/68))

## 0.1.5 (2026-02-18)

### Patch Changes

- chore: remove release environment requirement from publish workflow (by @BrendanRyan, [#58](https://github.com/tempoxyz/pympp/pull/58))

## 0.1.4 (2026-02-18)

### Patch Changes

- Moved `VerificationError` from `mpp.server.intent` to `mpp.errors` so that client-only imports no longer transitively load server dependencies. Added a re-export shim in `mpp.server.intent` for backwards compatibility and added import isolation tests to enforce the invariant. (by @BrendanRyan, [#55](https://github.com/tempoxyz/pympp/pull/55))
- Sorted imports to satisfy ruff I001 linting rules in `src/mpp/methods/tempo/intents.py`. (by @BrendanRyan, [#55](https://github.com/tempoxyz/pympp/pull/55))

## 0.1.3 (2026-02-18)

### Patch Changes

- fix: accept `transferWithMemo` calls in pre-broadcast validation when no explicit memo is required
- Aligns with mppx behavior — clients may auto-generate attribution memos via `transferWithMemo` even when the server request has no explicit memo. Previously, the server would reject these with `VerificationError: Invalid transaction: no matching payment call found`. (by @BrendanRyan, [#52](https://github.com/tempoxyz/pympp/pull/52))

## 0.1.2 (2026-02-17)

### Patch Changes

- Fixed PyPI publish workflow by using Python 3.12 for building (package requires >=3.12). (by @BrendanRyan, [#46](https://github.com/tempoxyz/pympp/pull/46))

## 0.1.1 (2026-02-17)

### Patch Changes

- Test publish to verify end-to-end PyPI release pipeline. (by @BrendanRyan, [#44](https://github.com/tempoxyz/pympp/pull/44))

## 0.1.0 (2026-02-17)

### Minor Changes

- Added HMAC-bound challenge IDs for stateless MCP transport security and support for optional description/externalId fields in ChargeRequest. (by @BrendanRyan, [#41](https://github.com/tempoxyz/pympp/pull/41))
- Renamed `@requires_payment` decorator to `@pay` across the codebase, including all documentation, examples, and tests. Added `server.pay()` decorator method on `Mpp` class. (by @BrendanRyan, [#41](https://github.com/tempoxyz/pympp/pull/41))
- Removed streaming payment support from the Tempo payment method. (by @BrendanRyan, [#41](https://github.com/tempoxyz/pympp/pull/41))

### Patch Changes

- Switched pytempo dependency from git reference to PyPI package version. (by @BrendanRyan, [#41](https://github.com/tempoxyz/pympp/pull/41))
- Fixed conformance issues by rejecting duplicate authentication parameters and requiring the `method` field in payment receipts. (by @BrendanRyan, [#41](https://github.com/tempoxyz/pympp/pull/41))
- Added `sort_keys=True` to all `json.dumps()` calls to ensure JCS (RFC 8785) canonical JSON serialization when generating challenge IDs and credentials. (by @BrendanRyan, [#41](https://github.com/tempoxyz/pympp/pull/41))
- Switched payment token from AlphaUSD to PathUSD by updating currency address from `0x20c0000000000000000000000000000000000001` to `0x20c0000000000000000000000000000000000000` and removed deprecated `ALPHA_USD` constant. (by @BrendanRyan, [#41](https://github.com/tempoxyz/pympp/pull/41))

## `pympp@0.0.1`

### Patch Changes

**Breaking:** `tempo()` now requires an explicit `intents` parameter. The implicit `ChargeIntent` default has been removed. (by @BrendanRyan, [#26](https://github.com/tempoxyz/pympp/pull/26))
- Initial release of pympp - HTTP 402 Payment Authentication for Python. (by @BrendanRyan, [#26](https://github.com/tempoxyz/pympp/pull/26))
