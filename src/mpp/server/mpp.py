"""Server payment engine: configured methods, route handlers and events."""

from __future__ import annotations

import inspect
from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import TYPE_CHECKING, Any

from pydantic import AliasChoices, ValidationError
from pydantic.fields import FieldInfo

from mpp import (
    PAYMENT_AUTHORIZATION_HEADER,
    Challenge,
    Credential,
    Receipt,
    _credential_expiry,
    _https,
    _payment_stage,
)
from mpp._parsing import (
    _PAYMENT_METHOD_ID_RE,
    ParseError,
    _b64_decode,
    _escape_quoted,
    _parse_timestamp,
    parse_received_authorization,
)
from mpp._replay_store import check_fallback_allowed
from mpp._typing import is_mapping
from mpp._validation import Validation
from mpp.errors import (
    InvalidChallengeError,
    InvalidPayloadError,
    MalformedCredentialError,
    OfferUnavailableError,
    PaymentExpiredError,
    PaymentMethodUnsupportedError,
    VerificationFailedError,
)
from mpp.events import (
    CHALLENGE_CREATED,
    PAYMENT_FAILED,
    PAYMENT_SUCCESS,
    EventDispatcher,
    EventHandler,
    Unsubscribe,
    _SnapshotEventDispatcher,
)
from mpp.identity import Route
from mpp.server._defaults import detect_realm, detect_secret_key
from mpp.server.compose import (
    ComposedHandler,
    SelectOffers,
    _Offer,
    _validate_options,
)
from mpp.server.http import Request
from mpp.server.method import (
    SETTLING_METHOD,
    RequestContext,
    ServerMethod,
    ValidateContext,
    VerifyContext,
    resolve,
)
from mpp.server.verify import (
    _application_meta,
    _authenticate_echo,
    _body_digest_error,
    _challenge_from_echo,
    _secret_keys,
)
from mpp.store import Store

if TYPE_CHECKING:
    from mpp.events import ServerPaymentSuccessPayload


class _ContextUnset:
    def __repr__(self) -> str:
        return "<unset>"


_CONTEXT_UNSET: Any = _ContextUnset()


class HandlerFactory:
    """Creates route handlers from route options, such as ``mpp.tempo.charge(amount="1")``."""

    def __init__(self, server: Mpp, methods: Sequence[ServerMethod]) -> None:
        self._server = server
        self.methods = tuple(methods)
        for method in self.methods:
            # Mpp checks the methods it is given; a factory built directly may name others.
            if not _PAYMENT_METHOD_ID_RE.fullmatch(method.name):
                raise ValueError(
                    f"Invalid payment method name {method.name!r}: "
                    "use lowercase letters only (a-z)."
                )
            # The intent is bound into the Challenge ID and a quoted-pair can only
            # carry Latin-1.
            if any(ord(character) > 0xFF for character in method.intent):
                raise ValueError(
                    f"Invalid payment intent {method.intent!r}: "
                    "use Latin-1 characters only (up to U+00FF)."
                )

    def __call__(self, **options: Any) -> ComposedHandler:
        """Configure the offers of this factory's methods for a route.

        Engine options: ``description``, ``meta`` (opaque challenge metadata),
        ``expires`` or ``expires_in``, ``body`` (bytes, string or JSON-like dict, or a
        callable receiving the :class:`~mpp.server.Request`, bound as a digest), and
        ``digest=True``, which binds each Challenge to the request's own body and accepts a
        Credential only with that body (requests without a body get no digest), like mppx's
        ``digest`` route option. Every other option, including a non-boolean ``digest`` (or
        any ``digest`` when a method's ``defaults`` or request model name one), is method
        input, merged over the method's ``defaults``.

        ``settle`` says when the payment settles, like mppx's ``settle`` route option.
        ``"before-handler"`` (the default) settles before the route's handler runs.
        ``"after-handler"`` checks the Credential first without spending it, runs the
        handler, and settles in ``await result.with_receipt(response)`` only when the
        handler's response status is under 400, so a failing handler charges nothing. One
        Credential runs the handler once. It supports ``evm`` charges settled by an x402
        facilitator only, since its ``/verify`` checks the payer can pay before the handler
        runs, and the authorization must stay valid at least 60 seconds after the request
        (x402 ``max_timeout_seconds`` and any ``expires_in`` of at least 120 seconds). Other
        methods, custom ``settle`` hooks, routes offering several methods, ``compose()``,
        MCP, ``pay()``, the FastAPI integration and ``PaymentMiddleware`` refuse it.
        """
        options = _validate_options(options)
        identity = Route.of(options.pop("identity", None))
        methods = _select(self.methods, options)
        # Decided on the offered methods: a route naming one of several currencies offers one.
        after_handler = _settle_option(options, methods)
        # Decided per offered method: one _select dropped never changes what digest means.
        offer_options = [_digest_option(options, [method]) for method in methods]
        for method, input in zip(methods, offer_options, strict=True):
            _check_input(method, input)
        _check_identity(self._server, methods, identity)
        composed = self._server._compose_implicit or len(methods) > 1
        selection = object() if composed and self._server.select_offers is not None else None
        return ComposedHandler._from_offers(
            [
                _Offer(self._server, method, input, selection, identity, after_handler)
                for method, input in zip(methods, offer_options, strict=True)
            ],
            composed=composed,
        )


def _request_body(request: Request) -> bytes | None:
    """The request's own body, bound by a route's ``digest=True`` option."""
    return request.body or None


def _digest_option(options: Mapping[str, Any], methods: Sequence[ServerMethod]) -> dict[str, Any]:
    """Turn a boolean ``digest`` route option into the ``body`` it binds.

    A method whose ``defaults`` or request model name ``digest`` takes it as method input
    instead.
    """
    options = dict(options)
    digest = options.get("digest")
    if not isinstance(digest, bool) or any(_takes_digest(m) for m in methods):
        return options
    del options["digest"]
    if digest:
        if options.get("body") is not None:
            raise ValueError("digest=True and body cannot both be set")
        options["body"] = _request_body
    return options


_AFTER_HANDLER_MIN_TIMEOUT_SECONDS = 120
"""Least x402 ``maxTimeoutSeconds`` for ``settle="after-handler"``: twice the 60 seconds an
authorization must stay valid past admission, leaving room to sign, send and run the handler."""


def _settle_option(options: dict[str, Any], methods: Sequence[ServerMethod]) -> bool:
    """Pop the ``settle`` route option; whether the route settles after its handler.

    A method whose ``defaults`` or request model name ``settle`` takes it as method input.
    """
    if "settle" not in options or any(_takes_digest(m, "settle") for m in methods):
        return False
    settle = options.pop("settle")
    if settle is None or settle == "before-handler":
        return False
    if settle != "after-handler":
        raise TypeError(
            f"Invalid settle option {settle!r}: use 'before-handler' or 'after-handler'."
        )
    if len(methods) > 1:
        names = ", ".join(method.key for method in methods)
        first = methods[0]
        raise TypeError(
            f"settle='after-handler' needs a route with one method, but {first.intent}() "
            f"offers {len(methods)}: {names}. Use one of them, such as "
            f"mpp['{first.key}'](), instead."
        )
    method = methods[0]
    if (
        method.name != "evm"
        or method.intent != "charge"
        or not method._verifies_before_settle
        or method.validate is None
        or method.broadcast is None
        or method.respond is not None
    ):
        raise TypeError(
            f"{method.key} can't settle after the handler: settle='after-handler' supports "
            "evm charges settled by an x402 facilitator only."
        )
    timeout = method._max_timeout_seconds
    if timeout is not None and timeout < _AFTER_HANDLER_MIN_TIMEOUT_SECONDS:
        raise TypeError(
            f"settle='after-handler' needs x402 max_timeout_seconds of at least "
            f"{_AFTER_HANDLER_MIN_TIMEOUT_SECONDS}, but the evm charge has {timeout}."
        )
    # The native client signs until the Challenge expires, so a short expires_in leaves no
    # authorization valid long enough to settle after the handler. An absolute expires is
    # checked when the Credential arrives.
    expires_in = options.get("expires_in")
    if isinstance(expires_in, timedelta) and expires_in < timedelta(
        seconds=_AFTER_HANDLER_MIN_TIMEOUT_SECONDS
    ):
        raise TypeError(
            f"settle='after-handler' needs expires_in of at least "
            f"{_AFTER_HANDLER_MIN_TIMEOUT_SECONDS} seconds, but the route has "
            f"{expires_in.total_seconds():g}."
        )
    return True


def _takes_digest(method: ServerMethod, key: str = "digest") -> bool:
    """Whether the method reads ``key`` (``digest`` by default) as its own input."""
    if key in (method.defaults or {}):
        return True
    model = method.method.request_model
    config = model.model_config
    # An explicit validate_by_name wins over populate_by_name, as in Pydantic.
    by_name = bool(
        config["validate_by_name"]
        if "validate_by_name" in config
        else config.get("populate_by_name")
    )
    # A model with validate_by_alias=False validates no field from its alias.
    by_alias = model.model_config.get("validate_by_alias") is not False
    return any(
        key in _input_keys(name, field, by_name, by_alias)
        for name, field in model.model_fields.items()
    )


def _input_keys(name: str, field: FieldInfo, by_name: bool, by_alias: bool = True) -> set[str]:
    """The input keys a request model field validates from (not the name it serializes to)."""
    alias = field.validation_alias
    if alias is None and field.alias is None:
        keys = {name}
    elif not by_alias:
        keys: set[str] = set()
    elif alias is None:
        keys = {field.alias or name}
    else:
        choices = alias.choices if isinstance(alias, AliasChoices) else [alias]
        # Only a direct alias reads the scalar option; a longer path (digest.tag) can't
        # read a key from a boolean, so it leaves body binding on.
        keys = {
            choice if isinstance(choice, str) else str(choice.path[0])
            for choice in choices
            if isinstance(choice, str)
            or (len(choice.path) == 1 and isinstance(choice.path[0], str))
        }
    if by_name:
        keys.add(name)
    return keys


def _check_identity(server: Mpp, methods: Sequence[ServerMethod], identity: Route) -> None:
    """Refuse identity a route could not enforce."""
    # A verifier that reads Authorization would lose its credential to the Payment Credential.
    if identity.authorization and not server.requires_auth:
        raise TypeError(
            "An identity verifier on this route reads Authorization: "
            "create the server with requires_auth=True."
        )
    # Preflight hooks (such as a session bootstrap) issue and settle their own challenges,
    # which the payment check cannot see.
    if identity.payment is not None:
        for method in methods:
            if method.preflight is not None:
                raise TypeError(
                    f"An identity payment check is not supported on {method.name}/"
                    f"{method.intent} routes with a preflight hook."
                )


class _Namespace:
    """Handler factories of one method name, such as ``mpp.tempo``."""

    def __init__(self, entries: dict[str, HandlerFactory]) -> None:
        self._entries = entries

    def __getattr__(self, name: str) -> HandlerFactory:
        entries = self.__dict__.get("_entries", {})
        if name in entries:
            return entries[name]
        raise AttributeError(name)

    def __getitem__(self, name: str) -> HandlerFactory:
        return self._entries[name]

    def __contains__(self, name: object) -> bool:
        return name in self._entries


def _select(methods: Sequence[ServerMethod], options: Mapping[str, Any]) -> list[ServerMethod]:
    """Keep the methods whose defaults agree with explicit route options.

    Several configured offers of one method, such as one per accepted currency, collapse
    to the one a route names; when none matches, the first one takes the route's value.
    """
    selected = [
        method
        for method in methods
        if not any(
            options.get(key) is not None and not _same(key, options[key], value)
            for key, value in (method.defaults or {}).items()
        )
    ]
    return selected or [methods[0]]


def _same(key: str, value: Any, other: Any) -> bool:
    """Whether two option values agree; currency addresses compare case-insensitively."""
    if key == "amount" and isinstance(value, Decimal) and isinstance(other, str):
        try:
            default = Decimal(other)
        except InvalidOperation:
            return False
        return default.is_finite() and value == default
    if key == "currency" and isinstance(value, str) and isinstance(other, str):
        return value.lower() == other.lower()
    return value == other


def _check_input(method: ServerMethod, options: Mapping[str, Any]) -> None:
    """Reject invalid method input when the route is configured, when that runs synchronously."""
    from mpp.server.compose import ROUTE_OPTION_KEYS

    input = {
        **(method.defaults or {}),
        **{
            key: value
            for key, value in options.items()
            if key not in ROUTE_OPTION_KEYS and value is not None
        },
    }
    if method.resolve_request is not None:
        if inspect.iscoroutinefunction(method.resolve_request):
            return
        try:
            input = method.resolve_request(RequestContext(request=input))
        except OfferUnavailableError:
            # Refused per request instead, so a composed route can still drop only this offer.
            return
        if inspect.isawaitable(input):
            if inspect.iscoroutine(input):
                input.close()
            return
    method.method.normalize_request(input)


def _validated_realm(realm: str) -> str:
    """Return ``realm`` if a Challenge can carry it, else raise ``ValueError``.

    Checked at startup rather than on every 402: the realm is bound into the
    Challenge ID and a quoted-pair can only carry Latin-1.
    """
    if any(ord(character) > 0xFF for character in realm):
        raise ValueError(
            f"Invalid realm {realm!r}: use Latin-1 characters only (up to U+00FF), "
            "such as the ASCII hostname."
        )
    try:
        _escape_quoted(realm)
    except ParseError:
        raise ValueError(
            f"Invalid realm {realm!r}: control characters are not allowed, use the ASCII hostname."
        ) from None
    return realm


class Mpp:
    """Server-side payment engine.

    Binds configured payment methods to a realm and secret key for stateless,
    HMAC-bound challenges, and creates route handlers from route options.

    Example:
        from mpp.server import Mpp, Request
        from mpp.methods.tempo import server as tempo

        mpp = Mpp(methods=tempo.charge(recipient="0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"))

        result = await mpp.charge(amount="0.50")(request)
        if result.status != 200:
            return result.challenge
        if result.response is not None:
            return result.response
        return result.with_receipt(Response.json({"data": "..."}))
    """

    def __init__(
        self,
        methods: ServerMethod | Sequence[ServerMethod | Sequence[ServerMethod]],
        *,
        realm: str | None = None,
        secret_key: str | Sequence[str] | None = None,
        store: Store | None = None,
        requires_auth: bool = False,
        unique_challenges: bool = True,
        select_offers: SelectOffers | None = None,
        require_https: bool | None = None,
    ) -> None:
        """Initialize the payment engine.

        Args:
            methods: A configured server method, or a sequence of them (nested sequences
                are flattened). Handlers of a sequence always compose their offers, so
                each method's ``can_offer`` applies; a single method's handler offers it
                directly.
            realm: Server realm. Auto-detected from the environment if omitted.
            secret_key: HMAC secret. Required unless ``MPP_SECRET_KEY`` is set. Pass
                ``[current, *previous]`` to rotate it: challenges are issued with the first
                key and verified with any, so those issued before the rotation still verify.
            store: Replay store shared by every method configured without its own, such
                as a Tempo or EVM charge built without ``store=``. Without either, such a
                method falls back to an in-memory store, logging a warning; in production
                or on a multi-instance platform this raises instead. Pass
                ``MemoryStore()`` to accept instance-local replay protection there.
            requires_auth: Read Payment credentials from ``Payment-Authorization`` so
                ``Authorization`` remains available for application authentication.
            unique_challenges: Disable only while rolling out nonce-aware verification
                to all replicas; enable afterward to prevent fixed-expiry collisions.
                While disabled, Tempo charge accepts only pull (transaction) credentials
                and rejects push (hash, Zone) and proof credentials, as mppx does with
                challengeNonce set to false, so set its ``supported_modes`` to ``["pull"]``.
                Zero-amount Tempo charges accept only proof credentials, so they can't be
                paid while it is disabled: keep it enabled for them.
            select_offers: Chooses which of a composed handler's available offers to
                advertise, given them in order as :class:`~mpp.server.ServerOffer`
                values and an :class:`~mpp.server.OfferSelectionContext`. It returns a
                non-empty, ordered subset of them. Credentials addressing an offer
                bypass it; x402 payments must pay a selected offer.
            require_https: HTTPS-only mode, like mppx's ``requireHttps``: answer 400 instead of
                a Challenge, and verify no Credential, unless an HTTP request's URL is
                ``https:``, its host is loopback, or its first ``X-Forwarded-Proto`` is
                ``https``. Defaults to the ``MPP_REQUIRE_HTTPS`` environment variable (``1`` or
                ``true``).

        Raises:
            RuntimeError: If a method has no store in a production runtime.
            ValueError: If a method name is not lowercase letters only, or a method
                intent or the realm has characters above U+00FF, or the realm has
                control characters.
        """
        self.methods = _flatten(methods)
        self._compose_implicit = isinstance(methods, Sequence)
        if not self.methods:
            raise ValueError("methods is required")
        for method in self.methods:
            # Fail at startup rather than on every 402: challenges can't carry the name.
            if not _PAYMENT_METHOD_ID_RE.fullmatch(method.name):
                raise ValueError(
                    f"Invalid payment method name {method.name!r}: "
                    "use lowercase letters only (a-z)."
                )
        if store is not None:
            for method in self.methods:
                if method.use_store is not None:
                    method.use_store(store)
        for method in self.methods:
            if method._has_store is not None and not method._has_store():
                name = method.key.replace("/", ".")
                check_fallback_allowed(name, f"{name}(store=...) or Mpp(store=...)")
        self.realm = _validated_realm(detect_realm() if realm is None else realm)
        self._secret_keys = _secret_keys(detect_secret_key() if secret_key is None else secret_key)
        self.unique_challenges = unique_challenges
        if select_offers is not None and not callable(select_offers):
            raise ValueError("select_offers must be callable")
        self.select_offers = select_offers
        self.requires_auth = requires_auth
        self.require_https = _https.required() if require_https is None else require_https
        """Whether HTTP requests must use HTTPS to get a Challenge or pay."""
        self.credential_header = PAYMENT_AUTHORIZATION_HEADER if requires_auth else None
        # Like mppx, listeners get snapshots they can't use to alter the payment.
        self._events: EventDispatcher = _SnapshotEventDispatcher()
        self._payment_success_hooks: set[tuple[str, str, int]] = set()
        for method in self.methods:
            self._register_payment_success_handler(method)
            if method._events is not None:
                # Events the method emits outside a request, such as session settlements.
                method._events.subscribe(
                    self._events, name=method.method.name, intent=method.method.intent
                )

        keys: dict[str, list[ServerMethod]] = {}
        intents: dict[str, list[ServerMethod]] = {}
        for method in self.methods:
            keys.setdefault(method.key, []).append(method)
            intents.setdefault(method.intent, []).append(method)
        self._handlers: dict[str, Any] = {
            key: HandlerFactory(self, group) for key, group in keys.items()
        }
        names: dict[str, dict[str, HandlerFactory]] = {}
        for key, factory in list(self._handlers.items()):
            name, intent = key.split("/", 1)
            names.setdefault(name, {})[intent] = factory
        for intent, group in intents.items():
            self._handlers.setdefault(intent, HandlerFactory(self, group))
        for name, entries in names.items():
            self._handlers.setdefault(name, _Namespace(entries))

    @property
    def secret_keys(self) -> tuple[str, ...]:
        """Challenge-binding secrets, current first: the first issues, any verifies."""
        return self._secret_keys

    @secret_keys.setter
    def secret_keys(self, value: str | Sequence[str]) -> None:
        self._secret_keys = _secret_keys(value)

    @property
    def secret_key(self) -> str:
        """The current challenge-binding secret, which issues challenges.

        Assigning a string replaces every key, so challenges bound to earlier keys stop
        verifying; assign ``[current, *previous]`` to keep them.
        """
        return self._secret_keys[0]

    @secret_key.setter
    def secret_key(self, value: str | Sequence[str]) -> None:
        self._secret_keys = _secret_keys(value)

    def __getitem__(self, key: str) -> Any:
        """Return the handler factory for ``"name/intent"`` or an intent, or a method namespace."""
        try:
            return self._handlers[key]
        except KeyError:
            raise KeyError(f"no payment method for {key!r}") from None

    def __getattr__(self, name: str) -> Any:
        handlers = self.__dict__.get("_handlers")
        if handlers is not None and name in handlers:
            return handlers[name]
        raise AttributeError(name)

    def __contains__(self, key: object) -> bool:
        return key in self._handlers

    def on(self, name: str, handler: EventHandler) -> Unsubscribe:
        """Register a server payment event handler."""
        return self._events.on(name, handler)

    def on_challenge_created(self, handler: EventHandler) -> Unsubscribe:
        """Register a handler for issued payment challenges."""
        return self.on(CHALLENGE_CREATED, handler)

    def on_payment_success(self, handler: EventHandler) -> Unsubscribe:
        """Register a handler for successful payment verification."""
        return self.on(PAYMENT_SUCCESS, handler)

    def on_payment_failed(self, handler: EventHandler) -> Unsubscribe:
        """Register a handler for failed payment verification."""
        return self.on(PAYMENT_FAILED, handler)

    def compose(self, *entries: tuple[Any, Mapping[str, Any]]) -> ComposedHandler:
        """Combine configured offers into one route handler.

        Each entry is ``(target, options)``, where ``target`` is a configured
        :class:`ServerMethod`, a ``"name/intent"`` key, or a handler factory such as
        ``mpp.tempo.charge``.
        """
        if not entries:
            raise ValueError("compose() requires at least one entry")
        handlers: list[ComposedHandler] = []
        for entry in entries:
            if not isinstance(entry, tuple) or len(entry) != 2:
                raise ValueError("compose() entries must be (method, options) tuples")
            target, options = entry
            if not isinstance(options, Mapping):
                raise ValueError("compose() options must be a mapping")
            if isinstance(target, str):
                factory = self._handlers.get(target if "/" in target else f"{target}/charge")
            elif isinstance(target, HandlerFactory):
                factory = target if target._server is self else None
            elif isinstance(target, ServerMethod) and target in self.methods:
                factory = HandlerFactory(self, [target])
            else:
                factory = None
            if not isinstance(factory, HandlerFactory):
                raise ValueError(f"payment method is not registered: {target!r}")
            handlers.append(factory(**options))
        if any(offer.after_handler for handler in handlers for offer in handler._offers):
            raise TypeError("compose() doesn't support routes with settle='after-handler' yet.")
        if self.select_offers is None:
            return ComposedHandler(*handlers)
        selection = object()
        return ComposedHandler._from_offers(
            [
                replace(offer, selection=selection)
                for handler in handlers
                for offer in handler._offers
            ],
            composed=True,
        )

    def _register_payment_success_handler(self, method: ServerMethod) -> None:
        """Forward successful payments to a method's optional callback."""
        handler = method.on_payment_success
        if handler is None:
            return
        # Copies of one configured method (such as one per accepted currency) share
        # their callback: register it once so each payment calls it once.
        hook = (method.name, method.intent, id(handler))
        if hook in self._payment_success_hooks:
            return
        self._payment_success_hooks.add(hook)

        def dispatch(payload: ServerPaymentSuccessPayload) -> Any:
            if payload["method"] != method.name or payload["intent"] != method.intent:
                return None
            settling = SETTLING_METHOD.get()
            if settling is not None and settling.on_payment_success is not handler:
                return None
            return handler(payload)

        self._events.on(PAYMENT_SUCCESS, dispatch)

    async def _prepare_credential(
        self,
        value: Credential | str,
        *,
        intent: str | None,
        request: dict[str, Any] | None,
        meta: dict[str, str] | None = _CONTEXT_UNSET,
        body: str | bytes | dict[str, Any] | None = _CONTEXT_UNSET,
        method_options: Mapping[str, Any] | None = None,
        http_request: Request | None = None,
    ) -> tuple[Credential, ServerMethod, dict[str, Any], Challenge]:
        """Authenticate and resolve a credential outside an HTTP route."""
        credential = self._parse_credential(value)

        echo = credential.challenge
        echoed_request, echoed_opaque = _authenticate_echo(
            credential,
            secret_key=self.secret_keys,
        )

        if echo.realm != self.realm:
            raise InvalidChallengeError(echo.id, "credential realm does not match")
        candidates = [
            candidate
            for candidate in self.methods
            if candidate.name == echo.method and candidate.intent == echo.intent
        ]
        if not candidates:
            if any(candidate.name == echo.method for candidate in self.methods):
                raise PaymentMethodUnsupportedError(f"{echo.method}/{echo.intent}")
            raise PaymentMethodUnsupportedError(echo.method)
        if intent is not None and echo.intent != intent:
            raise InvalidChallengeError(echo.id, "credential intent does not match")

        if not echo.expires:
            raise PaymentExpiredError(echo.expires)
        try:
            expires = _parse_timestamp(echo.expires)
        except ParseError as error:
            raise PaymentExpiredError(echo.expires) from error
        if expires.tzinfo is None:
            raise PaymentExpiredError(echo.expires)
        if http_request is not None and not _route_scope_matches(http_request, echoed_request):
            raise InvalidChallengeError(echo.id, "credential route does not match")

        echoed = _comparable(echoed_request)
        if request is None:
            # Methods sharing a name and intent may settle through different replay
            # stores: without the route's request, never guess which one issued it,
            # unless they all settle the same way (copies from one configuration).
            if len(candidates) > 1 and not _settle_alike(candidates):
                raise InvalidChallengeError(echo.id, _SEVERAL_METHODS)
            method = _select(candidates, {"currency": echoed_request.get("currency")})[0]
        else:
            # Read `request` as route input first. Only when no method accepts it as
            # route input is it compared as the echoed wire request (the 0.15 form), so an
            # input that reads both ways, such as `amount` in display or base units, is
            # always checked in its stricter route-input reading.
            matching: list[ServerMethod] = []
            exact: list[ServerMethod] = []
            scopes: dict[int, Any] = {}
            normalized = False
            expected_scope: Any = None
            wire_scope = False
            for candidate in candidates:
                try:
                    expected = await _expected_request(candidate, request, parsed=credential)
                except (ValidationError, TypeError, ValueError):
                    # Rejected as route input by the method's resolve_request or model.
                    continue
                normalized = True
                if _binding_matches(candidate, expected, echoed):
                    matching.append(candidate)
                    scopes[id(candidate)] = expected.get("_mppx_scope")
                    if _comparable(expected) == echoed:
                        exact.append(candidate)
            if not normalized and _comparable(request) == echoed:
                # The wire form matches every candidate alike.
                matching = list(candidates)
                expected_scope = request.get("_mppx_scope")
                wire_scope = True
            if not matching:
                raise InvalidChallengeError(echo.id, "credential request does not match")
            if len(matching) > 1 and exact:
                # Like compose, prefer the methods whose whole request the client signed.
                matching = exact
            if len(matching) > 1 and not _settle_alike(matching):
                raise InvalidChallengeError(
                    echo.id,
                    "credential matches several configured methods; "
                    "they cannot be told apart by request",
                )
            method = _select(matching, request)[0]
            if normalized:
                # Route issuance binds the normalized input's scope, including one the
                # method's resolve_request derives.
                expected_scope = scopes[id(method)]
            if not _custom_scope_matches(
                expected_scope, echoed_request.get("_mppx_scope"), wire=wire_scope
            ):
                raise InvalidChallengeError(echo.id, "credential scope does not match")
        # Checked against the method that matched: only it knows how long after expiry it
        # accepts the credential, and it checks a late one again itself (mppx).
        if _credential_expiry.is_expired(
            expires, datetime.now(UTC), _credential_expiry.grace_of(method, credential)
        ):
            raise PaymentExpiredError(echo.expires)
        unsupported = sorted(set(method_options or {}) - set(method.credential_options))
        if unsupported:
            raise TypeError(f"unsupported method option: {unsupported[0]}")

        if request is not None or meta is not _CONTEXT_UNSET or body is not _CONTEXT_UNSET:
            expected_meta = None if meta is _CONTEXT_UNSET else meta
            expected_body = None if body is _CONTEXT_UNSET else body
            if _application_meta(echoed_opaque) != _application_meta(expected_meta):
                raise InvalidChallengeError(echo.id, "credential opaque does not match")
            http_body = http_request.body if http_request is not None else None
            if digest_error := _body_digest_error(echo.digest, expected_body, http_body):
                raise InvalidChallengeError(echo.id, digest_error)
        elif http_request is not None and echo.digest is not None:
            # Without a route context, a digest still binds the request's own body. A route that
            # binds another value with body= issued its digest over that value, so say to pass it.
            if digest_error := _body_digest_error(echo.digest, None, http_request.body):
                raise InvalidChallengeError(
                    echo.id, f"{digest_error}; pass body= when the route binds a body"
                )

        challenge = _challenge_from_echo(echo, echoed_request, echoed_opaque)
        try:
            payload = method.method.parse_payload(credential.payload)
        except ValidationError as error:
            raise InvalidPayloadError(str(error)) from error
        input = {**echoed_request, **(method_options or {})}
        return replace(credential, payload=payload), method, input, challenge

    @staticmethod
    def _parse_credential(value: Credential | str) -> Credential:
        if isinstance(value, Credential):
            return value
        authorization = value if value.lower().startswith("payment ") else f"Payment {value}"
        try:
            return parse_received_authorization(authorization)
        except ParseError as error:
            raise MalformedCredentialError(str(error)) from error

    async def validate_credential(
        self,
        credential: Credential | str,
        *,
        intent: str | None = None,
        request: dict[str, Any] | None = None,
        meta: dict[str, str] | None = _CONTEXT_UNSET,
        body: str | bytes | dict[str, Any] | None = _CONTEXT_UNSET,
        http_request: Request | None = None,
        **method_options: Any,
    ) -> Validation:
        """Validate a bound credential without consuming payment state.

        Authenticates the credential's echoed challenge against this server's
        secret key (HMAC challenge ID, realm, method, expiry) before running
        the intent's non-mutating ``validate`` hook. The result is advisory —
        it confirms the credential is currently acceptable but does not
        settle, reserve, or consume the payment — so no payment events are
        emitted.

        Args:
            credential: A parsed ``Credential`` or its serialized form (the
                ``Authorization`` header value, with or without the
                ``Payment`` scheme prefix).
            intent: If provided, also require the credential to be bound to
                this intent name.
            request: If provided, also require the credential's echoed
                request to match. Accepts either the route input (such as
                ``{"amount": "0.50"}``, normalized like a route's options) or
                the echoed wire request itself (base-unit ``amount``,
                ``methodDetails``). Its ``_mppx_scope``, when given or derived
                by the method, must match the challenge's custom scope.
                Required when several separately configured methods share the
                credential's name and intent: it must then match exactly one of
                them. Copies from one configuration, such as one ``tempo.charge()``
                per accepted currency, share a verifier and settle without it.
            meta: Expected opaque challenge metadata. Supplying any request,
                meta, or body context checks all three bindings; omitted
                bindings are treated as absent.
            body: Expected request body for the challenge's digest binding.
            http_request: If provided, also require the challenge's signed route
                scope (HTTP method, route, path and query) to be this request's,
                as an HTTP route handler does, so a credential issued for one
                route cannot be spent on another. Without ``body``, a digest the
                challenge carries must match this request's own body.

        Returns:
            The intent's validation record for the accepted credential.

        Raises:
            MalformedCredentialError: If the credential cannot be parsed.
            InvalidChallengeError: If the challenge was not issued by this
                server or does not match the requested binding.
            PaymentExpiredError: If the echoed challenge has expired.
            PaymentMethodUnsupportedError: If the credential names a method
                or intent this server does not serve.
            VerificationFailedError: If the intent does not support
                non-mutating validation or rejects the credential.
        """
        prepared, method, input, challenge = await self._prepare_credential(
            credential,
            intent=intent,
            request=request,
            meta=meta,
            body=body,
            method_options=method_options,
            http_request=http_request,
        )
        if method.validate is None:
            raise VerificationFailedError(
                f"{method.intent} does not support non-mutating credential validation"
            )
        result = await method.validate(
            ValidateContext(
                credential=prepared,
                request=input,
                challenge=challenge,
                _http_request=http_request,
            )
        )
        if not isinstance(result, Validation):
            raise VerificationFailedError("Intent returned an invalid validation result")
        return result

    async def broadcast_credential(
        self,
        credential: Credential | str,
        *,
        intent: str | None = None,
        request: dict[str, Any] | None = None,
        meta: dict[str, str] | None = _CONTEXT_UNSET,
        body: str | bytes | dict[str, Any] | None = _CONTEXT_UNSET,
        http_request: Request | None = None,
        **method_options: Any,
    ) -> Receipt:
        """Revalidate and perform a bound credential's terminal operation.

        Applies the same challenge authentication as
        :meth:`validate_credential`, then runs the method's validate-then-broadcast
        lifecycle — the non-mutating ``validate`` hook followed by the terminal
        ``broadcast`` (or its combined ``verify`` hook). Emits the same payment
        success/failure events as HTTP route handlers.

        Args:
            credential: A parsed ``Credential`` or its serialized form.
            intent: If provided, also require the credential to be bound to
                this intent name.
            request: If provided, also require the credential's echoed
                request to match. Accepts either the route input (such as
                ``{"amount": "0.50"}``, normalized like a route's options) or
                the echoed wire request itself (base-unit ``amount``,
                ``methodDetails``). Its ``_mppx_scope``, when given or derived
                by the method, must match the challenge's custom scope.
                Required when several separately configured methods share the
                credential's name and intent: it must then match exactly one of
                them. Copies from one configuration, such as one ``tempo.charge()``
                per accepted currency, share a verifier and settle without it.
            meta: Expected opaque challenge metadata. Supplying any request,
                meta, or body context checks all three bindings; omitted
                bindings are treated as absent.
            body: Expected request body for the challenge's digest binding.
            http_request: If provided, also require the challenge's signed route
                scope (HTTP method, route, path and query) to be this request's,
                as an HTTP route handler does, so a credential issued for one
                route cannot be spent on another. Without ``body``, a digest the
                challenge carries must match this request's own body.

        Returns:
            The settlement receipt from the intent's terminal operation.

        Raises:
            The same challenge-authentication errors as
            :meth:`validate_credential`, or the intent's verification error
            if validation or settlement fails.
        """
        parsed = self._parse_credential(credential)
        try:
            prepared, method, input, challenge = await self._prepare_credential(
                parsed,
                intent=intent,
                request=request,
                meta=meta,
                body=body,
                method_options=method_options,
                http_request=http_request,
            )
        except Exception as error:
            echo = parsed.challenge
            event_method = next(
                (candidate.name for candidate in self.methods if candidate.name == echo.method),
                self.methods[0].name,
            )
            try:
                decoded_request = _b64_decode(echo.request) if echo.request else {}
            except ParseError:
                decoded_request = {}
            failed_request = decoded_request if isinstance(decoded_request, dict) else {}
            await self._events.emit(
                PAYMENT_FAILED,
                {
                    "challenge": _challenge_from_echo(echo, failed_request, None),
                    "credential": parsed,
                    "error": error,
                    "intent": intent or echo.intent,
                    "method": event_method,
                    "request": failed_request,
                    **_payment_stage.failure_fields(error),
                },
            )
            raise
        context = {
            "challenge": challenge,
            "credential": parsed,
            "intent": method.intent,
            "method": method.name,
            "request": challenge.request,
        }
        try:
            receipt, _ = await method.settle(
                VerifyContext(
                    credential=prepared,
                    request=input,
                    challenge=challenge,
                    _http_request=http_request,
                )
            )
        except Exception as error:
            await self._events.emit(
                PAYMENT_FAILED,
                {**context, "error": error, **_payment_stage.failure_fields(error)},
            )
            raise
        token = SETTLING_METHOD.set(method)
        try:
            await self._events.emit(PAYMENT_SUCCESS, {**context, "receipt": receipt})
        finally:
            SETTLING_METHOD.reset(token)
        return receipt


async def _expected_request(
    method: ServerMethod, request: Mapping[str, Any], *, parsed: Credential
) -> dict[str, Any]:
    input = {
        **(method.defaults or {}),
        **{key: value for key, value in request.items() if value is not None},
    }
    if method.resolve_request is not None:
        input = await resolve(
            method.resolve_request(RequestContext(request=input, credential=parsed))
        )
    return method.method.normalize_request(input)


def _binding_matches(
    method: ServerMethod, expected: Mapping[str, Any], echoed: Mapping[str, Any]
) -> bool:
    """Whether an echoed request pays for the expected one, through the method's stable binding.

    Like mppx's route validation, a method with a stable binding (such as a session whose
    challenges carry a per-request snapshot) compares only the fields that binding keeps.
    """
    expected = _comparable(expected)
    if method.stable_binding is None:
        return expected == echoed
    try:
        return dict(method.stable_binding(expected)) == dict(method.stable_binding(echoed))
    except Exception:
        return False


def _route_scope_matches(http_request: Request, echoed: Mapping[str, Any]) -> bool:
    """Whether an echoed request's signed route scope names this HTTP request.

    Route issuance binds ``Request.scope()`` as the wire ``_mppx_scope``, with any
    application scope under its ``custom`` key, which this does not compare.
    """
    scope = echoed.get("_mppx_scope")
    if not is_mapping(scope):
        return False
    engine = {key: value for key, value in scope.items() if key != "custom"}
    return engine == http_request.scope()


def _comparable(request: Mapping[str, Any]) -> dict[str, Any]:
    """A wire request without the route scope the engine binds into it."""
    return {key: value for key, value in request.items() if key != "_mppx_scope"}


def _custom_scope_matches(expected: Any, echoed: Any, *, wire: bool) -> bool:
    """Whether the application-defined scope a caller expects matches the echoed scope.

    Route issuance binds the method input's ``_mppx_scope`` under the signed scope's
    ``custom`` key next to engine route fields. Route input (``wire=False``) names
    the custom scope itself, compared as it is; a wire request (``wire=True``) names a
    whole signed scope, whose ``custom`` key is compared. Engine route fields are not
    checked, and a caller naming no scope checks none.
    """
    if expected is None:
        return True
    custom = echoed.get("custom") if is_mapping(echoed) else None
    if wire:
        return is_mapping(expected) and expected.get("custom") == custom
    # A method whose model passes the whole wire through names the whole signed scope.
    return expected == custom or expected == echoed


def _settle_alike(methods: Sequence[ServerMethod]) -> bool:
    """Whether methods share their settlement hooks, so any of them settles alike.

    Copies one configuration produces, such as one per accepted currency, share their
    hooks and so their verifier and replay store; separately configured methods don't.
    Hooks compare with ``==``, so bound methods of one object (``intent.verify``) count as shared.
    """
    first = methods[0]
    return all(
        method.verify == first.verify
        and method.validate == first.validate
        and method.broadcast == first.broadcast
        for method in methods[1:]
    )


_SEVERAL_METHODS = "credential matches several configured methods; pass request= to select one"


def _flatten(methods: Any) -> tuple[ServerMethod, ...]:
    """Flatten a server method or (nested) sequences of them."""
    if isinstance(methods, ServerMethod):
        return (methods,)
    flat: list[ServerMethod] = []
    for entry in methods:
        if isinstance(entry, ServerMethod):
            flat.append(entry)
        elif isinstance(entry, Sequence) and not isinstance(entry, str):
            flat.extend(_flatten(entry))
        else:
            raise TypeError(f"not a server payment method: {entry!r}")
    return tuple(flat)
