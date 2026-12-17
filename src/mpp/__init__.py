"""HTTP 402 Payment Authentication for Python.

Core types for the Payment HTTP Authentication Scheme.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal, cast

from mpp._canonical import canonical_b64url
from mpp._parsing import (
    ParseError,
    _b64_decode,
    _validate_expires,
    format_authorization,
    format_payment_receipt,
    format_www_authenticate,
    is_payment_authorization_header,
    parse_authorization,
    parse_payment_receipt,
    parse_www_authenticate,
)
from mpp._typing import is_dict
from mpp.errors import (
    BadRequestError,
    CredentialReplayedError,
    InsufficientBalanceError,
    InternalPaymentError,
    InvalidChallengeError,
    InvalidPayloadError,
    LegacyUnicodeEscapedChallengeError,
    MalformedCredentialError,
    MppError,
    MultipleCredentialsError,
    NoMethodFoundError,
    PaymentActionRequiredError,
    PaymentError,
    PaymentExpiredError,
    PaymentInsufficientError,
    PaymentMethodUnsupportedError,
    PaymentOutcomeUnknownError,
    PaymentRequiredError,
    PaymentSimulationError,
    SpendingLimitExceededError,
    VerificationFailedError,
)
from mpp.events import (
    CHALLENGE_CREATED,
    CHALLENGE_RECEIVED,
    CREDENTIAL_CREATED,
    PAYMENT_FAILED,
    PAYMENT_RESPONSE,
    PAYMENT_SUCCESS,
    WILDCARD_EVENT,
    EventDispatcher,
    PaymentEvent,
    PaymentEventName,
)

AUTHORIZATION_HEADER = "Authorization"
PAYMENT_AUTHORIZATION_HEADER = "Payment-Authorization"


def is_default_credential_header(header: str | None) -> bool:
    """True when the credential header is omitted or is the implicit Authorization default.

    ``Authorization`` is matched ASCII case-insensitively. It is the local configuration
    shorthand: a challenge received with an explicit ``header="Authorization"`` is
    rejected by the parser instead. The empty string is not the default.
    """
    return header is None or (header.isascii() and header.lower() == AUTHORIZATION_HEADER.lower())


def advertised_credential_header(header: str | None) -> str | None:
    """Return a credential header as it is advertised and bound into the challenge ID.

    ``Authorization`` (any case) or a missing value is the implicit protocol default and
    is intentionally not advertised on the wire, preserving the legacy challenge binding.
    The only other field a challenge may select is ``Payment-Authorization``, matched
    ASCII case-insensitively and returned in the spelling given, because clients echo a
    received challenge's ``header`` unchanged and its ID binds that spelling.

    Raises:
        ValueError: For any other value, including the empty string: servers must not
            advertise it (https://paymentauth.org).
    """
    if is_default_credential_header(header):
        return None
    if is_payment_authorization_header(header):
        return header
    raise ValueError(
        "Unsupported credential header: challenges may only select Payment-Authorization"
    )


def _canonical_credential_header(header: str | None) -> str | None:
    """Normalize a locally configured credential header before it is bound or emitted.

    ``Authorization`` (any case) or a missing value is the default and is not advertised,
    and any spelling of ``Payment-Authorization`` becomes the canonical one.

    Raises:
        ValueError: For any other value, including the empty string.
    """
    if advertised_credential_header(header) is None:
        return None
    return PAYMENT_AUTHORIZATION_HEADER


def _b64url_encode(data: str) -> str:  # pyright: ignore[reportUnusedFunction]  # used by tests
    """Encode a string to base64url without padding."""
    encoded = base64.urlsafe_b64encode(data.encode("utf-8")).decode("ascii")
    return encoded.rstrip("=")


def _b64url_encode_bytes(data: bytes) -> str:
    """Encode bytes to base64url without padding."""
    encoded = base64.urlsafe_b64encode(data).decode("ascii")
    return encoded.rstrip("=")


def generate_challenge_id(
    *,
    secret_key: str,
    realm: str,
    method: str,
    intent: str,
    request: dict[str, Any],
    expires: str | None = None,
    digest: str | None = None,
    opaque: dict[str, str] | None = None,
    header: str | None = None,
) -> str:
    """Generate HMAC-SHA256 challenge ID per spec.

    The challenge ID is computed as HMAC-SHA256 over the challenge parameters,
    cryptographically binding the ID to its contents. This enables stateless
    verification - the server can verify a challenge was issued by it without
    storing state.

    HMAC input format: realm|method|intent|request_b64|expires|digest|opaque
    (pipe-delimited). Challenges that advertise a credential header insert it
    immediately before the final opaque slot. Authorization is the implicit
    default and is never included, preserving the legacy binding.
    Output: base64url(HMAC-SHA256(secret_key, input))

    Args:
        secret_key: Server secret for HMAC computation.
        realm: Server realm (e.g., hostname).
        method: Payment method name (e.g., "tempo").
        intent: Intent name (e.g., "charge").
        request: Payment request parameters.
        expires: Optional expiration timestamp (ISO 8601).
        digest: Optional digest of request body.
        opaque: Optional server-defined correlation data.
        header: Optional HTTP field for the Payment credential. Authorization
            is omitted; a ``Payment-Authorization`` spelling is bound into the ID
            exactly as given, so a server verifying a credential passes the echoed
            value unchanged. Any other value raises ``ValueError``.

    Returns:
        Base64url-encoded HMAC-SHA256 of the challenge parameters.

    Example:
        challenge_id = generate_challenge_id(
            secret_key="my-server-secret",
            realm="api.example.com",
            method="tempo",
            intent="charge",
            request={"amount": "1000000", "currency": "0x...", "recipient": "0x..."},
        )
    """
    return _challenge_id(
        secret_key=secret_key,
        realm=realm,
        method=method,
        intent=intent,
        request=request,
        expires=expires,
        digest=digest,
        opaque_b64=canonical_b64url(opaque) if opaque is not None else "",
        header=header,
    )


def _challenge_id(
    *,
    secret_key: str,
    realm: str,
    method: str,
    intent: str,
    request: dict[str, Any],
    expires: str | None,
    digest: str | None,
    opaque_b64: str,
    header: str | None,
) -> str:
    """Compute the challenge ID over an already-encoded opaque parameter."""
    hmac_input = _challenge_input(
        realm=realm,
        method=method,
        intent=intent,
        request=request,
        expires=expires,
        digest=digest,
        opaque_b64=opaque_b64,
        header=header,
    )
    return _challenge_mac(secret_key.encode("utf-8"), hmac_input)


def _challenge_input(
    *,
    realm: str,
    method: str,
    intent: str,
    request: dict[str, Any],
    expires: str | None,
    digest: str | None,
    opaque_b64: str,
    header: str | None,
) -> bytes:
    """The HMAC input that binds a challenge ID, independent of the secret."""
    request_b64 = canonical_b64url(request)

    hmac_parts = [
        realm,
        method,
        intent,
        request_b64,
        expires or "",
        digest or "",
    ]
    advertised = advertised_credential_header(header)
    if advertised:
        hmac_parts.append(advertised)
    hmac_parts.append(opaque_b64)
    return "|".join(hmac_parts).encode("utf-8")


def _challenge_mac(secret_key: bytes, hmac_input: bytes) -> str:
    """The base64url HMAC-SHA256 challenge ID of an encoded HMAC input."""
    return _b64url_encode_bytes(hmac.new(secret_key, hmac_input, hashlib.sha256).digest())


def _json_equal(a: object, b: object) -> bool:
    """Compare decoded JSON values, telling booleans apart from numbers.

    Python treats True == 1 and False == 0, which JSON does not. Iterative, so
    deeply nested values the JSON decoder accepted cannot exhaust the stack.
    """
    stack: list[tuple[object, object]] = [(a, b)]
    while stack:
        left, right = stack.pop()
        if isinstance(left, bool) or isinstance(right, bool):
            if type(left) is not type(right) or left != right:
                return False
        elif isinstance(left, dict) and isinstance(right, dict):
            left_dict = cast("dict[str, object]", left)
            right_dict = cast("dict[str, object]", right)
            if left_dict.keys() != right_dict.keys():
                return False
            stack.extend((v, right_dict[k]) for k, v in left_dict.items())
        elif isinstance(left, list) and isinstance(right, list):
            left_list = cast("list[object]", left)
            right_list = cast("list[object]", right)
            if len(left_list) != len(right_list):
                return False
            stack.extend(zip(left_list, right_list, strict=True))
        elif isinstance(left, (dict, list)) or isinstance(right, (dict, list)):
            return False
        elif left != right and not (
            isinstance(left, float)
            and isinstance(right, float)
            and math.isnan(left)
            and math.isnan(right)
        ):
            return False
    return True


def _constant_time_equal(a: str, b: str) -> bool:
    """Constant-time string comparison to prevent timing attacks."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


@dataclass(frozen=True, slots=True)
class Challenge:
    """A parsed payment challenge from a WWW-Authenticate header.

    Example:
        challenge = Challenge(
            id="challenge-id",
            method="tempo",
            intent="charge",
            request={"amount": "1000000", "currency": "0x...", "recipient": "0x..."},
        )

        # Create with HMAC-bound ID (recommended for servers):
        challenge = Challenge.create(
            secret_key="my-server-secret",
            realm="api.example.com",
            method="tempo",
            intent="charge",
            request={"amount": "1000000", ...},
        )
    """

    id: str
    method: str
    intent: str
    request: dict[str, Any]
    realm: str = ""
    request_b64: str = ""
    digest: str | None = None
    expires: str | None = None
    description: str | None = None
    opaque: dict[str, str] | None = None
    header: str | None = None
    # The issuer's encoded opaque parameter, kept so that the credential
    # echoes it unchanged (clients MUST NOT modify opaque). Used only while it
    # still decodes to opaque; otherwise the canonical encoding is used.
    _opaque_b64: str | None = field(default=None, repr=False, compare=False)
    # Set by the header parser when a bound parameter held a \uXXXX escape: the value
    # read differs from the one the issuer bound, so clients refuse to pay it. Never
    # serialized.
    _legacy_unicode_escape: bool = field(default=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        # A locally constructed challenge emits the canonical spelling. The parser keeps a
        # received challenge's spelling instead (see ``parse_www_authenticate``).
        canonical = _canonical_credential_header(self.header)
        if canonical != self.header:
            object.__setattr__(self, "header", canonical)

    @property
    def credential_header(self) -> str:
        """HTTP field a client must use for the payment credential.

        ``Authorization`` when the challenge omits ``header``, and the canonical
        ``Payment-Authorization`` for any spelling of it.
        """
        # ``header`` is always absent or a Payment-Authorization spelling.
        return PAYMENT_AUTHORIZATION_HEADER if self.header is not None else AUTHORIZATION_HEADER

    @classmethod
    def create(
        cls,
        *,
        secret_key: str,
        realm: str,
        method: str,
        intent: str,
        request: dict[str, Any],
        expires: str | None = None,
        digest: str | None = None,
        description: str | None = None,
        meta: dict[str, str] | None = None,
        header: str | None = None,
    ) -> Challenge:
        """Create a Challenge with an HMAC-bound ID.

        The challenge ID is computed as HMAC-SHA256 over the challenge parameters,
        cryptographically binding the ID to its contents. This enables stateless
        verification - the server can verify a challenge was issued by it without
        storing state.

        Args:
            secret_key: Server secret for HMAC computation.
            realm: Server realm (e.g., hostname).
            method: Payment method name (e.g., "tempo").
            intent: Intent name (e.g., "charge").
            request: Payment request parameters.
            expires: Optional expiration timestamp (ISO 8601).
            digest: Optional digest of request body.
            description: Optional human-readable description.
            meta: Optional server-defined correlation data (stored as opaque).
            header: Optional HTTP field for the Payment credential: ``Payment-Authorization``
                (bound and emitted in its canonical spelling), or ``Authorization`` (the
                implicit default, not advertised). Any other value, including the empty
                string, raises ``ValueError``.

        Returns:
            A Challenge with an HMAC-bound ID.
        """
        if expires:
            _validate_expires(expires)
        if meta is not None and (
            not isinstance(meta, dict)
            or any(
                not isinstance(key, str) or not isinstance(value, str)
                for key, value in meta.items()
            )
        ):
            raise ValueError("meta must be a dictionary of strings to strings")
        header = _canonical_credential_header(header)
        challenge_id = generate_challenge_id(
            secret_key=secret_key,
            realm=realm,
            method=method,
            intent=intent,
            request=request,
            expires=expires,
            digest=digest,
            opaque=meta,
            header=header,
        )
        request_b64 = canonical_b64url(request)
        return cls(
            id=challenge_id,
            method=method,
            intent=intent,
            request=request,
            realm=realm,
            request_b64=request_b64,
            digest=digest,
            expires=expires,
            description=description,
            opaque=meta,
            header=header,
        )

    @classmethod
    def from_www_authenticate(cls, header: str) -> Challenge:
        """Parse a Challenge from a WWW-Authenticate header value."""
        return parse_www_authenticate(header)

    def to_www_authenticate(self, realm: str) -> str:
        """Serialize to a WWW-Authenticate header value."""
        return format_www_authenticate(self, realm)

    def verify(self, secret_key: str, realm: str) -> bool:
        """Verify the challenge ID matches the expected HMAC.

        Recomputes the HMAC from the challenge parameters and compares
        to the stored ID. This allows stateless verification - if the
        IDs match, the server knows it issued this challenge with these
        exact parameters.

        Args:
            secret_key: Server secret used to generate the original ID.
            realm: Server realm used to generate the original ID.

        Returns:
            True if the ID is valid, False otherwise.
        """
        expected_id = _challenge_id(
            secret_key=secret_key,
            realm=realm,
            method=self.method,
            intent=self.intent,
            request=self.request,
            expires=self.expires,
            digest=self.digest,
            opaque_b64=self._encoded_opaque() or "",
            header=self.header,
        )
        return _constant_time_equal(self.id, expected_id)

    def _encoded_opaque(self) -> str | None:
        """Encoded opaque parameter, as the issuer sent it when known.

        Returns the issuer's string while it still decodes to opaque, the
        canonical encoding of opaque otherwise, and None without opaque.
        """
        if self.opaque is None:
            return None
        if self._opaque_b64:
            try:
                if _json_equal(_b64_decode(self._opaque_b64), self.opaque):
                    return self._opaque_b64
            except ParseError:
                pass
        return canonical_b64url(self.opaque)

    def to_echo(self) -> ChallengeEcho:
        """Create a ChallengeEcho for use in credentials.

        Returns:
            A ChallengeEcho with the challenge parameters.
        """
        opaque_b64 = self._encoded_opaque()
        return ChallengeEcho(
            id=self.id,
            realm=self.realm,
            method=self.method,
            intent=self.intent,
            request=self.request_b64,
            expires=self.expires,
            digest=self.digest,
            opaque=opaque_b64,
            header=self.header,
            description=self.description,
        )

    def is_same_payment(self, other: Challenge) -> bool:
        """Whether ``other`` asks for the same payment as this approved Challenge.

        A Credential for ``other`` then pays what the payer approved, as mppx's
        ``Challenge.isSamePayment``. Servers issue a new Challenge on every 402, so its
        ``id`` and ``expires`` change, and they add issuance-only metadata to ``opaque``
        (the per-issuance nonce ``_mpp_nonce``, mppx's legacy ``_mppx_nonce`` and
        ``_mppx_identity``, and the expiry grace marker). Tempo sessions also advance
        ``methodDetails.sessionSnapshot``. This ignores those and compares everything else:
        realm, method, intent, request, description, digest, credential header and the
        server's own metadata.

        Use it when a payer approves a Challenge, then fetches a fresh one before paying.

        Args:
            other: The freshly issued Challenge.

        Returns:
            True when both Challenges ask for the same payment.
        """
        return _json_equal(_payment_terms(self), _payment_terms(other))


_ISSUANCE_META_KEYS = frozenset(
    # The last is _credential_expiry.EXPIRY_GRACE_KEY, which imports this module.
    {"_mpp_nonce", "_mppx_nonce", "_mppx_identity", "_mppx_expiry_grace"}
)
"""Reserved opaque keys servers set on each issuance, as mppx's ``ChallengeMeta.routeMeta``."""


def _payment_terms(challenge: Challenge) -> dict[str, object]:
    """A Challenge's payment terms, without the fields that change on every issuance."""
    request: dict[str, Any] = dict(challenge.request)
    if challenge.method == "tempo" and challenge.intent == "session":
        details = request.get("methodDetails")
        if isinstance(details, dict):
            # Snapshots advance session state; the session method validates them against
            # the unchanged payment terms before authorizing the next credential.
            details = {
                key: value
                for key, value in cast("dict[str, object]", details).items()
                if key != "sessionSnapshot"
            }
            if details:
                request["methodDetails"] = details
            else:
                del request["methodDetails"]
    raw_opaque: object = challenge.opaque
    # Only metadata objects carry the reserved keys; keep any other opaque value as is,
    # as mppx does for Challenges received over other transports (MCP).
    opaque: object = (
        {key: value for key, value in raw_opaque.items() if key not in _ISSUANCE_META_KEYS}
        if is_dict(raw_opaque)
        else raw_opaque
    )
    return {
        "realm": challenge.realm,
        "method": challenge.method,
        "intent": challenge.intent,
        "request": request,
        "description": challenge.description,
        "digest": challenge.digest,
        "header": advertised_credential_header(challenge.header),
        "opaque": opaque or None,
    }


@dataclass(frozen=True, slots=True)
class ChallengeEcho:
    """Challenge echo in credential (echoes server challenge parameters).

    This is included in the credential to bind the payment to the original challenge.
    The `request` field is the raw base64url string (not re-encoded).

    Example:
        echo = ChallengeEcho(
            id="challenge-id",
            realm="api.example.com",
            method="tempo",
            intent="charge",
            request="eyJhbW91bnQiOiIxMDAwIn0",
        )
    """

    id: str
    realm: str
    method: str
    intent: str
    request: str
    expires: str | None = None
    digest: str | None = None
    opaque: str | None = None
    header: str | None = None
    description: str | None = None

    def __post_init__(self) -> None:
        # The echo keeps the challenge's spelling unchanged: the challenge ID binds it.
        advertised = advertised_credential_header(self.header)
        if advertised != self.header:
            object.__setattr__(self, "header", advertised)


@dataclass(frozen=True, slots=True)
class Credential:
    """The credential passed to the verify function.

    Contains the challenge echo and the payment proof.

    Example:
        echo = ChallengeEcho(
            id="challenge-id",
            realm="api.example.com",
            method="tempo",
            intent="charge",
            request="eyJhbW91bnQiOiIxMDAwIn0",
        )
        credential = Credential(
            challenge=echo,
            payload={"type": "transaction", "signature": "0x..."},
        )
    """

    challenge: ChallengeEcho
    payload: dict[str, Any]
    source: str | None = None
    # The x402 payment payload a server converted this credential from, with the route's
    # resource when the payload left it out. Methods that settle through an x402 facilitator
    # forward its extensions and resource. Never serialized.
    _x402_payment: dict[str, Any] | None = field(default=None, repr=False, compare=False)

    @classmethod
    def from_authorization(cls, header: str) -> Credential:
        """Parse a Credential from an Authorization header value."""
        return parse_authorization(header)

    def to_authorization(self) -> str:
        """Serialize to an Authorization header value."""
        return format_authorization(self)


@dataclass(frozen=True, slots=True)
class Receipt:
    """Payment receipt returned after verification.

    Example:
        from datetime import datetime, UTC

        receipt = Receipt(
            status="success",
            timestamp=datetime.now(UTC),
            reference="0x...",
        )
    """

    status: Literal["success"]
    timestamp: datetime
    reference: str
    method: str = "tempo"
    external_id: str | None = None
    subscription_id: str | None = None
    extra: dict[str, Any] | None = None
    extensions: dict[str, Any] | None = None
    payer: str | None = None
    """Payer identity verified by the payment method (``Validation.payer``).

    Server-side only: set on receipts returned by server verification and
    never serialized into the ``Payment-Receipt`` header.
    """
    funding_currency: str | None = None
    """Currency actually debited to fund the payment, when known.

    Serialized as ``fundingCurrency``. For Tempo pull-mode charges this is the
    swap input token of a DEX auto-swap route, or the charge currency otherwise.
    """

    @classmethod
    def from_payment_receipt(cls, header: str) -> Receipt:
        """Parse a Receipt from a Payment-Receipt header value."""
        return parse_payment_receipt(header)

    def to_payment_receipt(self) -> str:
        """Serialize to a Payment-Receipt header value."""
        return format_payment_receipt(self)

    @classmethod
    def success(
        cls,
        reference: str,
        timestamp: datetime | None = None,
        method: str = "tempo",
        external_id: str | None = None,
        subscription_id: str | None = None,
        funding_currency: str | None = None,
    ) -> Receipt:
        """Create a success receipt with current timestamp."""
        return cls(
            status="success",
            timestamp=timestamp or datetime.now(UTC),
            reference=reference,
            method=method,
            external_id=external_id,
            subscription_id=subscription_id,
            funding_currency=funding_currency,
        )


from . import _body_digest as BodyDigest  # noqa: E402
from . import _expires as Expires  # noqa: E402
from . import stores  # noqa: E402
from .methods import Method  # noqa: E402
from .runtime import ClientMethod, CredentialParams  # noqa: E402
from .store import MemoryStore, Store  # noqa: E402

if TYPE_CHECKING:
    from mpp import tempo as tempo
    from mpp.client._httpx import Client as Client
    from mpp.server import Mpp as _Server

    Server = _Server  # Explicit imports only: star imports must not load the server.
else:

    def __getattr__(name: str) -> Any:
        # Loading the server eagerly would pull it into every client-only import.
        if name == "tempo":
            from importlib import import_module

            return import_module("mpp.tempo")
        if name == "Client":
            from mpp.client._httpx import Client

            return Client
        if name == "Server":
            from mpp.server import Mpp

            return Mpp
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "AUTHORIZATION_HEADER",
    "BadRequestError",
    "BodyDigest",
    "CHALLENGE_CREATED",
    "CHALLENGE_RECEIVED",
    "CREDENTIAL_CREATED",
    "Challenge",
    "ChallengeEcho",
    "Client",
    "ClientMethod",
    "Credential",
    "CredentialParams",
    "CredentialReplayedError",
    "EventDispatcher",
    "Expires",
    "InsufficientBalanceError",
    "InternalPaymentError",
    "InvalidChallengeError",
    "InvalidPayloadError",
    "LegacyUnicodeEscapedChallengeError",
    "MalformedCredentialError",
    "MultipleCredentialsError",
    "MemoryStore",
    "MppError",
    "Method",
    "NoMethodFoundError",
    "PAYMENT_AUTHORIZATION_HEADER",
    "PAYMENT_FAILED",
    "PAYMENT_RESPONSE",
    "PAYMENT_SUCCESS",
    "ParseError",
    "PaymentActionRequiredError",
    "PaymentError",
    "PaymentEvent",
    "PaymentEventName",
    "PaymentExpiredError",
    "PaymentInsufficientError",
    "PaymentMethodUnsupportedError",
    "PaymentOutcomeUnknownError",
    "PaymentRequiredError",
    "PaymentSimulationError",
    "Receipt",
    "SpendingLimitExceededError",
    "Store",
    "VerificationFailedError",
    "WILDCARD_EVENT",
    "advertised_credential_header",
    "canonical_b64url",
    "format_authorization",
    "format_payment_receipt",
    "format_www_authenticate",
    "generate_challenge_id",
    "is_default_credential_header",
    "parse_authorization",
    "parse_payment_receipt",
    "parse_www_authenticate",
    "stores",
]
