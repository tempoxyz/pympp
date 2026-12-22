"""EVM charge: EIP-3009 authorizations for MPP and x402 clients.

``charge`` defines the ``evm/charge`` method. One intent verifies both native
Payment-auth ``evm/charge`` credentials and x402 ``exact`` payloads, and
settles either through an x402 facilitator or a custom ``settle`` hook.
"""

from __future__ import annotations

import copy
import inspect
import json
import logging
import re
import threading
import time
import uuid
import weakref
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal, TypeAlias, cast
from urllib.parse import urlsplit, urlunsplit

import anyio
import anyio.lowlevel
import anyio.to_thread
import rfc8785
from eth_utils.address import to_checksum_address
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    field_validator,
    model_validator,
)

from mpp import Credential, Receipt
from mpp._did import parse_pkh_source
from mpp._replay_store import check_fallback_allowed
from mpp._typing import is_list, is_mapping
from mpp._validation import Validation
from mpp.errors import (
    CredentialReplayedError,
    InternalPaymentError,
    InvalidPayloadError,
    VerificationFailedError,
)
from mpp.methods import Method
from mpp.methods.evm._eip3009 import (
    authorization_domain,
    challenge_hash,
    network_of,
    recover_authorizer,
    to_source,
)
from mpp.store import MemoryStore, _is_claimed, _require_atomic, release_claim, try_claim
from mpp.x402._server import ROUTE_BINDING_EXTENSION, RouteBinding, is_x402_credential
from mpp.x402._tempo_settlement import SALT_KEY as TEMPO_SETTLEMENT_SALT
from mpp.x402._tempo_settlement import recipient_of as tempo_settlement_recipient
from mpp.x402._types import (
    EIP3009,
    EXACT_SCHEME,
    X402_VERSION,
    PaymentPayload,
    PaymentRequirements,
    ResourceInfo,
    X402FormatError,
    failure_reason,
    parse_eip3009_payload,
    parse_supported_response,
)
from mpp.x402.facilitator import Facilitator, FacilitatorError
from mpp.x402.siwx import EXTENSION_KEY as SIWX_EXTENSION
from mpp.x402.siwx import SiwxOptions

if TYPE_CHECKING:
    from mpp.store import Store

logger = logging.getLogger(__name__)
_warned_fallback_store = False


class _ClaimCacheFull(Exception):
    """The in-process claim cache holds as many live claims as it may."""


class _ClaimCache(MemoryStore):
    """In-process claims that expire with their authorization.

    A claim only has to outlive its authorization's ``validBefore``: after that
    the authorization can't settle on-chain, and ``ChargeIntent`` caps how far in
    the future that can be. Each claim is a replay marker that expires a minute after
    it (see :func:`~mpp.store.try_claim`), so memory is bounded by the payment rate
    times that window. Live claims, pending or settled, are never evicted: at
    ``max_entries`` the cache refuses new claims (the payment fails without a new
    challenge) rather than forget a payment and invite a second one.
    """

    def __init__(self, max_entries: int = 1_000_000) -> None:
        super().__init__(max_entries=max_entries)

    def _check_capacity(self, key: str) -> None:
        try:
            super()._check_capacity(key)
        except RuntimeError as error:
            message = "in-process EVM claim cache is full; configure a store"
            raise _ClaimCacheFull(message) from error


def _fallback_store(option: str = "evm.charge(store=...) or Mpp(store=...)") -> _ClaimCache:
    """Create the in-memory claim store used when no store is configured.

    Args:
        option: Where the caller passes a store, named in the production error.

    Raises:
        RuntimeError: If the runtime looks like production (see
            :func:`mpp._replay_store.production_runtime`).
    """
    check_fallback_allowed("evm.charge", option)
    global _warned_fallback_store
    if not _warned_fallback_store:
        _warned_fallback_store = True
        logger.warning(
            "evm.charge has no store configured and is using an in-memory store. Replay "
            "protection is scoped to this process, so an authorization accepted by one "
            "worker or replica can be submitted again through another. Pass a shared "
            "store (e.g. mpp.stores.RedisStore) via evm.charge(store=...) when running "
            "more than one instance."
        )
    return _ClaimCache()


CREDENTIAL_TYPE = "authorization"
"""The only EVM charge credential type: an EIP-3009 authorization."""

_ADDRESS_RE = re.compile(r"0x[0-9a-fA-F]{40}")
_HASH_RE = re.compile(r"0x[0-9a-fA-F]{64}")
_SIGNATURE_RE = re.compile(r"0x[0-9a-fA-F]{130}")
# uint256 values have at most 78 digits; longer strings could not be parsed safely.
_ATOMIC_RE = re.compile(r"[0-9]{1,78}")
_MAX_X402_EXTRA_BYTES = 8 * 1024
_MAX_X402_EXTENSIONS_BYTES = 16 * 1024

_MAX_SAFE_INTEGER = 2**53 - 1
# Nesting past this would exhaust the recursion limit when the terms are deep-copied.
_MAX_X402_EXTRA_DEPTH = 64
"""Largest integer a JavaScript number holds exactly."""
"""Largest canonical x402_extra, leaving room in the 64 KiB PAYMENT-REQUIRED header."""
_UINT256_MAX = 2**256 - 1


@dataclass(frozen=True, slots=True)
class Authorization:
    """A verified EIP-3009 authorization passed to a custom ``settle`` hook.

    Attributes:
        credential: The credential that carried the authorization.
        payload: The native ``authorization`` payload.
        request: The canonical charge request it pays.
        source: The payer's ``did:pkh`` source.
    """

    credential: Credential
    payload: dict[str, Any]
    request: dict[str, Any]
    source: str


@dataclass(frozen=True, slots=True)
class Settlement:
    """What a custom ``settle`` hook may return instead of a bare reference.

    Attributes:
        reference: The settlement reference (a transaction hash).
        extensions: Settlement data to pass through on the receipt and the x402
            ``PAYMENT-RESPONSE``, keyed by extension name, such as an x402
            facilitator's ``SettleResponse.extensions``.
    """

    reference: str
    extensions: dict[str, Any] | None = None


SettleFn: TypeAlias = Callable[[Authorization], str | Settlement | Awaitable[str | Settlement]]
"""Settles a verified authorization and returns its reference (a transaction hash),
or a :class:`Settlement` that also carries settlement extensions."""

_MAX_EXTENSIONS_BYTES = 4096
"""Largest serialized settle extensions a receipt carries; larger ones are dropped."""
_MAX_EXTENSIONS_DEPTH = 8
"""Deepest nesting settle extensions may have; deeper ones are dropped."""


def _within_bounds(value: Any, depth_limit: int, size_limit: int) -> bool:
    """Check nesting and a lower bound on serialized size without recursion.

    Every node, key and string character costs at least one byte of JSON, so the walk
    stops as soon as the value can't fit in ``size_limit`` bytes, before any
    serialization, and hostile depth can't overflow the stack.
    """
    stack: list[tuple[Any, int]] = [(value, 1)]
    budget = size_limit
    while stack:
        node, depth = stack.pop()
        budget -= 1
        children: list[Any]
        if is_mapping(node):
            mapping: Mapping[Any, Any] = node
            # JSON names are strings; a non-string key could collide with one (1 and "1").
            if not all(isinstance(key, str) for key in mapping):
                return False
            budget -= sum(len(key) for key in mapping)
            children = list(mapping.values())
        elif isinstance(node, list | tuple):
            children = list(cast("list[Any] | tuple[Any, ...]", node))
        elif isinstance(node, str):
            budget -= len(node)
            continue
        else:
            continue
        if depth > depth_limit or budget < 0:
            return False
        if budget - len(children) < 0:
            return False
        stack.extend((child, depth + 1) for child in children)
    return budget >= 0


def _json_extensions(extensions: Any) -> dict[str, Any] | None:
    """Normalize settler extensions to the JSON the receipt header carries.

    A value that isn't a JSON object, nests deeper than 8 levels, serializes past
    4 KiB as the receipt encodes it (ASCII-escaped JSON), or holds a value the
    x402 header codec can't canonicalize (such as a lone surrogate or an integer
    beyond 2**53 - 1) is dropped, as in mppx, so a settled payment never fails on
    its receipt or overflows a client's header limit.
    """
    if not is_mapping(extensions):
        return None
    try:
        # A settler's custom mapping can fail while it is walked; the payment has already
        # settled, so drop its extensions instead of failing the receipt.
        if not _within_bounds(extensions, _MAX_EXTENSIONS_DEPTH, _MAX_EXTENSIONS_BYTES):
            return None
        # Payment-Receipt serializes with json.dumps' default ensure_ascii, so measure that.
        serialized = json.dumps(extensions, allow_nan=False, separators=(",", ":"))
        if len(serialized) > _MAX_EXTENSIONS_BYTES:
            return None
        value = json.loads(serialized)
        # PAYMENT-RESPONSE decoding canonicalizes with RFC 8785, which also rejects
        # lone surrogates and integers a JavaScript number can't hold exactly.
        rfc8785.dumps(value)
    except Exception:
        return None
    return cast("dict[str, Any]", value) if isinstance(value, dict) and value else None


def _parse_authorization_payload(payload: Any) -> dict[str, Any]:
    if not is_mapping(payload):
        raise InvalidPayloadError("EVM charge payload must be an object")
    if payload.get("type") != CREDENTIAL_TYPE:
        raise InvalidPayloadError("EVM charge payload type must be 'authorization'")
    for key, pattern in (
        ("from", _ADDRESS_RE),
        ("to", _ADDRESS_RE),
        ("nonce", _HASH_RE),
        ("signature", _SIGNATURE_RE),
        ("value", _ATOMIC_RE),
        ("validAfter", _ATOMIC_RE),
        ("validBefore", _ATOMIC_RE),
    ):
        value = payload.get(key)
        if not isinstance(value, str) or not pattern.fullmatch(value):
            raise InvalidPayloadError(f"EVM charge payload {key} is malformed")
    salt = payload.get(TEMPO_SETTLEMENT_SALT)
    if salt is not None and (not isinstance(salt, str) or not _HASH_RE.fullmatch(salt)):
        raise InvalidPayloadError(f"EVM charge payload {TEMPO_SETTLEMENT_SALT} is malformed")
    for key in ("value", "validAfter", "validBefore"):
        if int(payload[key]) > _UINT256_MAX:
            raise InvalidPayloadError(f"EVM charge payload {key} is out of range")
    return dict(payload)


class AuthorizationPayload(BaseModel):
    """The native ``authorization`` credential payload: a signed EIP-3009 transfer."""

    model_config = ConfigDict(frozen=True, populate_by_name=True)

    type: Literal["authorization"]
    from_: str = Field(alias="from")
    to: str
    value: str
    valid_after: str = Field(alias="validAfter")
    valid_before: str = Field(alias="validBefore")
    nonce: str
    signature: str
    tempo_settlement_salt: str | None = Field(default=None, alias="tempoSettlementSalt")
    """Salt of the Tempo facilitator's ``nonce-v1`` recipient binding, set only on
    credentials converted from an x402 payment and forwarded to the facilitator."""

    @model_validator(mode="before")
    @classmethod
    def _check(cls, data: Any) -> dict[str, Any]:
        return _parse_authorization_payload(data)

    @field_validator("tempo_settlement_salt")
    @classmethod
    def _check_salt(cls, salt: str | None) -> str | None:
        # Checked here too, since the field also fills from its Python name.
        if salt is not None and not _HASH_RE.fullmatch(salt):
            raise InvalidPayloadError(f"EVM charge payload {TEMPO_SETTLEMENT_SALT} is malformed")
        return salt


class MethodDetails(BaseModel):
    """EVM details of a charge request."""

    model_config = ConfigDict(populate_by_name=True)

    chain_id: StrictInt = Field(alias="chainId")
    credential_types: list[StrictStr] = Field(alias="credentialTypes")
    decimals: StrictInt


class ChargeRequest(BaseModel):
    """The wire ``evm/charge`` request: atomic amount and checksummed addresses."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    amount: str = Field(pattern=r"^[0-9]{1,78}$")
    currency: str = Field(pattern=r"^0x[0-9a-fA-F]{40}$")
    recipient: str = Field(pattern=r"^0x[0-9a-fA-F]{40}$")
    method_details: MethodDetails = Field(alias="methodDetails")
    extra: dict[str, str] | None = None
    external_id: str | None = Field(default=None, alias="externalId")


charge: Method[ChargeRequest, AuthorizationPayload] = Method(
    name="evm",
    intent="charge",
    request_model=ChargeRequest,
    payload_model=AuthorizationPayload,
)
"""The native Payment-auth ``evm/charge`` method."""


def _timestamp(value: str | None) -> int:
    """Return an ISO 8601 instant as Unix seconds, or 0 when absent or invalid."""
    if not value:
        return 0
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return 0
    return int(parsed.timestamp()) if parsed.tzinfo is not None else 0


def _same_address(left: Any, right: Any) -> bool:
    return isinstance(left, str) and isinstance(right, str) and left.lower() == right.lower()


class ChargeIntent:
    """Verify and settle EVM charges paid with EIP-3009 authorizations.

    Created by :func:`mpp.methods.evm.evm`; most servers don't construct it
    directly.

    Args:
        name: EIP-712 domain name of the token's authorizations.
        version: EIP-712 domain version of the token's authorizations.
        facilitator: x402 facilitator that verifies and settles payments.
        settle: Custom settlement hook. When set, the facilitator is not used,
            and the hook is responsible for chain-state checks and replay
            protection beyond this intent's store claim.
        max_timeout_seconds: x402 ``maxTimeoutSeconds`` advertised to clients.
        route_binding: How x402 payments bind to scoped routes, as in mppx.
            ``"required"`` accepts only payments carrying mppx's route binding on
            routes with a framework scope, body digest or metadata;
            ``"resource"`` also accepts payments bound by their echoed terms and
            resource URL, which other x402 clients send.
        max_validity_seconds: Longest an x402 authorization may stay valid from
            now (default one hour); longer-lived ones are rejected. Native
            credentials may also run to their challenge's expiry.
        store: Optional store that claims each authorization before
            settlement so concurrent requests can't settle it twice.
        siwx: Optional x402 ``sign-in-with-x`` options: wallets that prove their
            address and that ``grant`` approves get the resource without paying.
        x402_extensions: x402 extensions declared in every ``PAYMENT-REQUIRED``, such
            as a Bazaar discovery declaration (``bazaar``). They can't override the
            ``mppx`` route binding or ``sign-in-with-x``, which are left out.
    """

    name = "charge"

    def __init__(
        self,
        *,
        name: str,
        version: str,
        facilitator: Facilitator | None = None,
        settle: SettleFn | None = None,
        max_timeout_seconds: int = 300,
        route_binding: RouteBinding = "required",
        store: Store | None = None,
        max_validity_seconds: int = 3600,
        siwx: SiwxOptions | None = None,
        x402_extra: Mapping[str, Any] | None = None,
        x402_extensions: Mapping[str, Any] | None = None,
    ) -> None:
        if facilitator is None and settle is None:
            raise ValueError("EVM charge requires a facilitator or a settle hook")
        if isinstance(max_timeout_seconds, bool) or not isinstance(max_timeout_seconds, int):
            raise ValueError("max_timeout_seconds must be an integer")
        if max_timeout_seconds <= 0:
            raise ValueError("max_timeout_seconds must be positive")
        if (
            isinstance(max_validity_seconds, bool)
            or not isinstance(max_validity_seconds, int)
            or max_validity_seconds < max_timeout_seconds
        ):
            raise ValueError("max_validity_seconds must be an integer >= max_timeout_seconds")
        self.max_validity_seconds = max_validity_seconds
        if route_binding not in ("required", "resource"):
            raise ValueError("route_binding must be 'required' or 'resource'")
        self.route_binding: RouteBinding = route_binding
        self.domain_name = name
        self.domain_version = version
        self.facilitator = facilitator
        self._support_check: tuple[Facilitator, _SupportCheck] | None = None
        self.settle = settle
        self.max_timeout_seconds = max_timeout_seconds
        self._store = store
        if siwx is not None and not isinstance(siwx, SiwxOptions):
            raise ValueError("siwx must be mpp.x402.siwx.SiwxOptions")
        self.siwx = siwx
        if x402_extra is not None and not is_mapping(x402_extra):
            raise ValueError("x402_extra must be an object")
        # Normalize to the JSON the challenge carries, so credentials echoing it match exactly.
        # Require RFC 8785 JSON, which the x402 header decoder also requires of echoed values.
        self.x402_extra: dict[str, Any] = {}
        if x402_extra:
            try:
                text = json.dumps(dict(x402_extra), allow_nan=False)
                # After json.dumps, which refuses circular values, so the walk ends.
                _check_x402_extra(x402_extra)
                self.x402_extra = json.loads(text)
                encoded = rfc8785.dumps(self.x402_extra)
            except _X402ExtraError:
                raise
            except (TypeError, ValueError, RecursionError, rfc8785.CanonicalizationError) as error:
                raise ValueError("x402_extra must be canonical JSON (RFC 8785)") from error
            # Every offer repeats it in one PAYMENT-REQUIRED header, which decoders cap at 64 KiB.
            if len(encoded) > _MAX_X402_EXTRA_BYTES:
                raise ValueError(
                    f"x402_extra must be at most {_MAX_X402_EXTRA_BYTES} bytes of JSON"
                )
            # Check a requested Tempo recipient binding once, so payments never hit a bad one.
            try:
                tempo_settlement_recipient({"extra": self.x402_extra})
            except ValueError as error:
                raise ValueError(f"x402_extra: {error}") from error
        if x402_extensions is not None and not is_mapping(x402_extensions):
            raise ValueError("x402_extensions must be an object")
        # Normalize to the JSON the challenge carries, which clients echo in the payment payload.
        self.x402_extensions: dict[str, Any] = {}
        if x402_extensions:
            try:
                text = json.dumps(dict(x402_extensions), allow_nan=False)
                _check_x402_extra(x402_extensions, "x402_extensions")
                declared = json.loads(text)
                encoded = rfc8785.dumps(declared)
            except _X402ExtraError:
                raise
            except (TypeError, ValueError, RecursionError, rfc8785.CanonicalizationError) as error:
                raise ValueError("x402_extensions must be canonical JSON (RFC 8785)") from error
            # PAYMENT-REQUIRED carries it, and the client echoes it in PAYMENT-SIGNATURE, both of
            # which decoders cap at 64 KiB alongside the offers and the signed authorization.
            if len(encoded) > _MAX_X402_EXTENSIONS_BYTES:
                raise ValueError(
                    f"x402_extensions must be at most {_MAX_X402_EXTENSIONS_BYTES} bytes of JSON"
                )
            self.x402_extensions = {
                key: value
                for key, value in declared.items()
                if key not in (ROUTE_BINDING_EXTENSION, SIWX_EXTENSION)
            }
            # PAYMENT-REQUIRED decoders require each extension to hold info and schema objects.
            for key, value in self.x402_extensions.items():
                if not (
                    is_mapping(value)
                    and is_mapping(value.get("info"))
                    and is_mapping(value.get("schema"))
                ):
                    raise ValueError(
                        f"x402_extensions.{key} must be an object with info and schema objects"
                    )

    # -- request helpers -------------------------------------------------

    @staticmethod
    def _chain_id(request: Mapping[str, Any]) -> int:
        details = request.get("methodDetails")
        chain_id = details.get("chainId") if is_mapping(details) else None
        if isinstance(chain_id, bool) or not isinstance(chain_id, int):
            raise VerificationFailedError("EVM charge request is missing methodDetails.chainId")
        return chain_id

    def _domain(self, request: Mapping[str, Any]) -> dict[str, Any]:
        return authorization_domain(
            name=self.domain_name,
            version=self.domain_version,
            chain_id=self._chain_id(request),
            currency=request["currency"],
        )

    def x402_requirements(self, request: dict[str, Any]) -> PaymentRequirements:
        """Return the x402 ``exact`` requirements that pay a charge request."""
        return {
            "scheme": EXACT_SCHEME,
            "network": network_of(self._chain_id(request)),
            "amount": request["amount"],
            "asset": to_checksum_address(request["currency"]),
            "payTo": to_checksum_address(request["recipient"]),
            "maxTimeoutSeconds": self.max_timeout_seconds,
            # Deep copy: a facilitator editing nested values must not change the configured terms.
            "extra": {
                **copy.deepcopy(self.x402_extra),
                "assetTransferMethod": EIP3009,
                "name": self.domain_name,
                "version": self.domain_version,
            },
        }

    async def x402_offers_network(self, request: dict[str, Any]) -> bool:
        """Whether to offer x402 for a charge request on its network.

        Before offering x402, a charge settled by its facilitator checks that the
        facilitator lists ``exact`` x402 v2 payments on the network in ``GET /supported``.
        Otherwise a misconfigured server, such as a Base mainnet charge on a testnet
        facilitator, would offer a payment that fails only after the buyer signed it.
        A custom ``settle`` hook, a facilitator without ``supported()`` and a route with
        SIWX (whose sign-in challenge rides on the x402 offer) skip the check.
        """
        if self.settle is not None or self.siwx is not None or self.facilitator is None:
            return True
        facilitator = self.facilitator
        checked = self._support_check
        # Follow a facilitator swapped in after construction.
        if checked is None or checked[0] is not facilitator:
            checked = self._support_check = (facilitator, _support_check(facilitator))
        return await checked[1].supports(facilitator, network_of(self._chain_id(request)))

    def x402_credential_payload(
        self, payment: PaymentPayload, request: dict[str, Any]
    ) -> tuple[dict[str, Any], str | None]:
        """Convert an x402 EIP-3009 payload to the native authorization payload."""
        body = payment["payload"]
        if not isinstance(body.get("authorization"), Mapping):
            raise VerificationFailedError(
                "EVM charge only supports x402 EIP-3009 authorization payloads"
            )
        try:
            parsed = parse_eip3009_payload(body)
        except X402FormatError as error:
            raise InvalidPayloadError(str(error)) from error
        authorization = parsed["authorization"]
        payload = {
            "type": CREDENTIAL_TYPE,
            "from": authorization["from"],
            "to": authorization["to"],
            "value": authorization["value"],
            "validAfter": authorization["validAfter"],
            "validBefore": authorization["validBefore"],
            "nonce": authorization["nonce"],
            "signature": parsed["signature"],
        }
        # The Tempo facilitator recomputes the buyer's recipient commitment from this salt.
        if parsed.get(TEMPO_SETTLEMENT_SALT) is not None:
            payload[TEMPO_SETTLEMENT_SALT] = parsed[TEMPO_SETTLEMENT_SALT]
        return payload, to_source(address=authorization["from"], chain_id=self._chain_id(request))

    def _facilitator_payment(
        self, credential: Credential, payload: Mapping[str, Any], request: dict[str, Any]
    ) -> tuple[PaymentPayload, PaymentRequirements]:
        requirements = self.x402_requirements(request)
        body: dict[str, Any] = {
            "authorization": {
                "from": payload["from"],
                "to": payload["to"],
                "value": payload["value"],
                "validAfter": payload["validAfter"],
                "validBefore": payload["validBefore"],
                "nonce": payload["nonce"],
            },
            "signature": payload["signature"],
        }
        # Forward the x402 client's Tempo recipient-binding salt, as mppx does.
        salt = payload.get(TEMPO_SETTLEMENT_SALT)
        if is_x402_credential(credential) and isinstance(salt, str):
            body[TEMPO_SETTLEMENT_SALT] = salt
        payment: PaymentPayload = {
            "x402Version": X402_VERSION,
            "accepted": requirements,
            "payload": body,
        }
        # Facilitators read the client's ``extensions`` and ``resource`` (Bazaar catalogs
        # resources from them), so forward them as x402 servers do. A SIWX proof and the route
        # binding are checked here, not by the facilitator, and both carry the request query
        # string (the SIWX ``uri``, the binding's scope), so they stay here. Copies, so a
        # facilitator editing what verify got can't change what settle sends.
        echoed = credential._x402_payment if is_x402_credential(credential) else None
        if echoed is not None:
            extensions = echoed.get("extensions")
            if is_mapping(extensions):
                forwarded = {
                    k: copy.deepcopy(v)
                    for k, v in extensions.items()
                    if k not in (SIWX_EXTENSION, ROUTE_BINDING_EXTENSION)
                }
                if forwarded:
                    payment["extensions"] = forwarded
            resource = echoed.get("resource")
            if is_mapping(resource) and isinstance(resource.get("url"), str):
                forwarded_resource = _facilitator_resource(resource)
                if forwarded_resource is not None:
                    payment["resource"] = forwarded_resource
        return payment, requirements

    # -- verification ----------------------------------------------------

    async def validate(self, credential: Credential, request: dict[str, Any]) -> Validation:
        """Check an authorization without settling it.

        Checks the payment terms, validity window, challenge binding and
        signature locally, then asks the facilitator (when it settles) whether
        the authorization is still payable.
        """
        payload = _parse_authorization_payload(credential.payload)
        raw_details = request.get("methodDetails")
        details: Mapping[str, Any] = raw_details if is_mapping(raw_details) else {}
        chain_id = self._chain_id(request)

        credential_types = details.get("credentialTypes")
        if not is_list(credential_types) or CREDENTIAL_TYPE not in credential_types:
            raise VerificationFailedError(
                "EVM authorization credentials are not supported for this challenge"
            )
        if details.get("splits"):
            raise VerificationFailedError("EVM authorization credentials do not support splits")
        if not _same_address(payload["to"], request.get("recipient")):
            raise VerificationFailedError("EVM authorization recipient mismatch")
        if payload["value"] != request.get("amount"):
            raise VerificationFailedError("EVM authorization amount mismatch")
        if not is_x402_credential(credential):
            expected_nonce = challenge_hash(credential.challenge.id, credential.challenge.realm)
            if payload["nonce"].lower() != expected_nonce:
                raise VerificationFailedError("EVM authorization challenge hash mismatch")

        now = int(time.time())
        if int(payload["validAfter"]) > now:
            raise VerificationFailedError("EVM authorization is not valid yet")
        if int(payload["validBefore"]) <= now:
            raise VerificationFailedError("EVM authorization has expired")
        # The payer picks validBefore; cap it so claims (and an authorization a
        # facilitator holds) can't stay live indefinitely. A native credential
        # may run to its challenge's expiry, which the server set and HMAC-binds.
        limit = now + self.max_validity_seconds
        if not is_x402_credential(credential):
            limit = max(limit, _timestamp(credential.challenge.expires))
        if int(payload["validBefore"]) > limit:
            raise VerificationFailedError("EVM authorization is valid for too long")

        try:
            signer = recover_authorizer(
                domain=self._domain(request), payload=payload, signature=payload["signature"]
            )
        except Exception as error:
            raise VerificationFailedError("EVM authorization signature is invalid") from error
        if not _same_address(signer, payload["from"]):
            raise VerificationFailedError("EVM authorization signature mismatch")

        payer = to_checksum_address(payload["from"])
        if credential.source is not None:
            source = parse_pkh_source(credential.source)
            if (
                source is None
                or source.chain_id != chain_id
                or not _same_address(source.address, payer)
            ):
                raise VerificationFailedError("EVM authorization source mismatch")

        # A claimed authorization was settled (or is settling) already. Report it
        # as a replay before the facilitator calls it unpayable; clients treat a 402
        # after a signed authorization as final, so they never pay twice.
        claim = self._claim_key(payload, request)
        if self._store is not None and _is_claimed(await self._store.get(claim)):
            raise CredentialReplayedError("EVM authorization has already been used")

        if self.settle is None and self.facilitator is not None:
            payment, requirements = self._facilitator_payment(credential, payload, request)
            try:
                verified = await self.facilitator.verify(payment, requirements)
            except FacilitatorError as error:
                raise InternalPaymentError() from error
            if not verified["isValid"]:
                raise VerificationFailedError(
                    failure_reason(verified.get("invalidReason"), "EVM facilitator verify failed")
                )

        return Validation(
            credential=credential,
            details={"payer": payer},
            intent=self.name,
            request=request,
            payer=payer,
        )

    def _claim_key(self, payload: Mapping[str, Any], request: Mapping[str, Any]) -> str:
        return ":".join(
            (
                "mpp:evm:authorization",
                str(self._chain_id(request)),
                str(request["currency"]).lower(),
                str(payload["from"]).lower(),
                str(payload["nonce"]).lower(),
            )
        )

    async def broadcast(self, credential: Credential, request: dict[str, Any]) -> Receipt:
        """Settle a validated authorization and return its receipt."""
        payload = _parse_authorization_payload(credential.payload)
        payer = to_checksum_address(payload["from"])
        claim_key = self._claim_key(payload, request)
        if self._store is None:
            self._store = _fallback_store()
        store = _require_atomic(self._store, "evm.charge")
        # An authorization can't settle after validBefore, so its claim lapses a minute later.
        # A claim an earlier release stored ("pending" or the settlement reference) still
        # counts as claimed.
        expires = (max(int(payload["validBefore"]), int(time.time())) + 60) * 1000
        owner = uuid.uuid4().hex
        try:
            claimed = await try_claim(store, claim_key, expires, owner)
        except _ClaimCacheFull as error:
            # Refuse without a new challenge rather than forget a live claim.
            raise InternalPaymentError() from error
        if not claimed:
            raise CredentialReplayedError("EVM authorization has already been used")

        try:
            reference, extensions = await self._settle(credential, payload, request)
        except (VerificationFailedError, InvalidPayloadError):
            # Nothing settled: let the payer retry with the same authorization.
            await release_claim(store, claim_key, owner)
            raise
        # Snapshot before the next await so a settler that reuses one mapping across
        # payments can't change this receipt's extensions.
        settled_extensions = _json_extensions(extensions)

        return Receipt(
            status="success",
            timestamp=datetime.now(UTC),
            reference=reference,
            method="evm",
            # The receipt's own ``extensions`` member, as mppx writes it. Receipt.extensions
            # holds the receipt's extra top-level members, so it lands under that key.
            extensions={"extensions": settled_extensions} if settled_extensions else None,
            payer=payer,
        )

    async def _settle(
        self, credential: Credential, payload: dict[str, Any], request: dict[str, Any]
    ) -> tuple[str, Any]:
        if self.settle is not None:
            if not is_x402_credential(credential):
                # Only an x402 payment carries the Tempo recipient-binding salt.
                payload = {k: v for k, v in payload.items() if k != TEMPO_SETTLEMENT_SALT}
            authorization = Authorization(
                credential=credential,
                payload=payload,
                request=request,
                source=to_source(address=payload["from"], chain_id=self._chain_id(request)),
            )
            result: Any = self.settle(authorization)
            if inspect.isawaitable(result):
                result = await result
            extensions = result.extensions if isinstance(result, Settlement) else None
            reference = result.reference if isinstance(result, Settlement) else result
            if not isinstance(reference, str) or not reference:
                raise InternalPaymentError() from TypeError(
                    "settle hook must return a non-empty reference string"
                )
            return reference, extensions

        assert self.facilitator is not None
        payment, requirements = self._facilitator_payment(credential, payload, request)
        try:
            settled = await self.facilitator.settle(payment, requirements)
        except FacilitatorError as error:
            # The facilitator may have broadcast the transfer before failing.
            raise InternalPaymentError() from error
        if not settled["success"]:
            if settled.get("errorReason") == "settlement_pending":
                # The transfer was broadcast and may still confirm: keep the claim
                # and answer without a retry challenge so the payer isn't charged twice.
                raise InternalPaymentError() from FacilitatorError(
                    "facilitator settlement is pending"
                )
            raise VerificationFailedError(
                failure_reason(settled.get("errorReason"), "EVM facilitator settlement failed")
            )
        if not settled["transaction"]:
            raise InternalPaymentError() from ValueError(
                "facilitator reported success without a transaction"
            )
        return settled["transaction"], settled.get("extensions")


_SUPPORT_CHECK_TTL_SECONDS = 60.0
"""How long an answer that omits a network, or a failed check, is remembered."""

_SUPPORTED_TIMEOUT_SECONDS = 5.0
"""How long to wait for ``GET /supported`` before offering without the check."""


class _SupportCheck:
    """A facilitator's ``GET /supported`` check, shared by every offer that uses it.

    A supported network is remembered for the process. An unsupported one, and a
    check that fails, times out or returns something unreadable, are remembered for
    a minute, so a facilitator outage costs at most one wait a minute rather than
    one on every 402. Failed checks never withhold the offer. The check holds no
    reference to its facilitator, so the registry below can drop it with the client.
    """

    def __init__(self) -> None:
        self._supported: set[str] = set()
        self._unsupported_until: dict[str, float] = {}
        self._unchecked_until: dict[str, float] = {}
        self._pending: dict[tuple[str, object], anyio.Event] = {}
        # Networks whose synchronous supported() runs in a worker thread, which a timeout
        # abandons but can't stop: no second thread starts for one until it returns.
        self._workers: set[str] = set()

    async def supports(self, facilitator: Facilitator, network: str) -> bool:
        # Concurrent 402s share one request per event loop: an anyio.Event can only be
        # awaited on the loop that created it.
        key = (network, anyio.lowlevel.current_token())
        while True:
            if network in self._supported:
                return True
            now = time.monotonic()
            if self._unsupported_until.get(network, 0.0) > now:
                return False
            if self._unchecked_until.get(network, 0.0) > now:
                return True
            pending = self._pending.get(key)
            if pending is None:
                break
            # Read the in-flight request's answer once it lands.
            await pending.wait()
        # A request already cancelled starts no new check: only one under way finishes.
        await anyio.lowlevel.checkpoint_if_cancelled()
        event = self._pending[key] = anyio.Event()
        answer = True
        try:
            # Finish the check (bounded by its timeout) even if this request is cancelled,
            # so its answer is remembered for the 402s that follow.
            with anyio.CancelScope(shield=True):
                answer = await self._ask(facilitator, network)
        finally:
            del self._pending[key]
            event.set()
        return answer

    async def _call(self, supported: Callable[[], Any], network: str) -> Any:
        """Call a facilitator's ``supported()`` so the check's timeout can bound it.

        A coroutine function is awaited. Any other callable runs in a worker thread, so a
        blocking client can't hold up the event loop, and its answer is dropped once the
        timeout passes. While an earlier call's thread for the network is still running, the
        check fails (and offers x402) without starting another.
        """
        if inspect.iscoroutinefunction(supported):
            return await supported()
        workers = self._workers
        with _support_checks_lock:
            if network in workers:
                raise RuntimeError("an earlier supported() call is still running")
            workers.add(network)
        # "started" once the thread runs; "dropped" when the wait ended before it did, so a
        # thread starting later does nothing and the network can be checked again.
        state = {"started": False, "dropped": False}

        def run() -> Any:
            with _support_checks_lock:
                if state["dropped"]:
                    return None
                state["started"] = True
            try:
                return supported()
            finally:
                with _support_checks_lock:
                    workers.discard(network)

        try:
            result = await anyio.to_thread.run_sync(run, abandon_on_cancel=True)
        finally:
            with _support_checks_lock:
                if not state["started"]:
                    state["dropped"] = True
                    workers.discard(network)
        if inspect.isawaitable(result):
            result = await result
        return result

    async def _ask(self, facilitator: Facilitator, network: str) -> bool:
        supported: Any = getattr(facilitator, "supported", None)
        if not callable(supported):
            self._supported.add(network)
            return True
        response: Any = None
        try:
            with anyio.move_on_after(_SUPPORTED_TIMEOUT_SECONDS):
                response = parse_supported_response(await self._call(supported, network))
        except Exception:
            response = None
        if response is None:
            # A failed, late or unreadable answer offers x402 rather than withholding it.
            self._unchecked_until[network] = time.monotonic() + _SUPPORT_CHECK_TTL_SECONDS
            return True
        networks = [
            kind["network"]
            for kind in response["kinds"]
            if kind["scheme"] == EXACT_SCHEME and kind["x402Version"] == X402_VERSION
        ]
        if network in networks:
            self._supported.add(network)
            return True
        self._unsupported_until[network] = time.monotonic() + _SUPPORT_CHECK_TTL_SECONDS
        # Log only network ids, a bounded number of them, never other facilitator text.
        listed = [item for item in networks if isinstance(item, str) and _NETWORK.fullmatch(item)]
        logger.warning(
            "the x402 facilitator does not support exact payments on %s, so routes on it "
            "offer no x402 payment. It supports: %s.",
            network,
            ", ".join(dict.fromkeys(listed[:_LOGGED_NETWORKS])) or "none",
        )
        return False


_NETWORK = re.compile(r"[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}")
"""A CAIP-2 network id, such as ``eip155:8453``."""

_LOGGED_NETWORKS = 20
"""How many supported networks the unsupported-network warning lists at most."""

_support_checks: dict[int, _SupportCheck] = {}
_support_checks_lock = threading.Lock()


def _support_check(facilitator: Facilitator) -> _SupportCheck:
    """The ``GET /supported`` check of a facilitator client, shared by every offer using it.

    Checks are keyed by the client object itself (not by equality), as mppx keys them,
    and dropped once the client is collected. A client that can't be weakly referenced
    gets a check of its own.
    """
    key = id(facilitator)
    # Servers on several threads share the registry: one check per client, never two.
    with _support_checks_lock:
        check = _support_checks.get(key)
        if check is None:
            check = _SupportCheck()
            try:
                weakref.finalize(facilitator, _support_checks.pop, key, None)
            except TypeError:
                return check
            _support_checks[key] = check
        return check


def _facilitator_resource(resource: Mapping[str, Any]) -> ResourceInfo | None:
    """The resource as forwarded to the facilitator: the request URL without its query
    string or fragment, which identify one request rather than the resource and stay on
    this server. None for a URL that can't be parsed, which is not forwarded."""
    url: str = resource["url"]
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    path = parts.path or ("/" if parts.netloc else "")
    return cast(
        "ResourceInfo",
        {
            **copy.deepcopy(dict(resource)),
            "url": urlunsplit((parts.scheme, parts.netloc, path, "", "")),
        },
    )


class _X402ExtraError(ValueError):
    """``x402_extra`` holds a value a credential could not echo back unchanged."""


def _check_x402_extra(value: Any, name: str = "x402_extra") -> None:
    """Refuse non-string keys, which JSON would merge or rename, floats beyond
    2**53, which a JavaScript client echoes as integers the header decoder refuses,
    and nesting deeper than _MAX_X402_EXTRA_DEPTH, which deepcopy cannot copy."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        children: list[Any]
        if is_mapping(item):
            if not all(isinstance(key, str) for key in item):
                raise _X402ExtraError(f"{name} object keys must be strings")
            children = list(item.values())
        elif isinstance(item, list | tuple):
            children = list(cast("list[Any] | tuple[Any, ...]", item))
        else:
            if isinstance(item, float) and abs(item) > _MAX_SAFE_INTEGER:
                raise _X402ExtraError(f"{name} numbers must be at most 2**53 - 1 in magnitude")
            continue
        if depth >= _MAX_X402_EXTRA_DEPTH:
            raise _X402ExtraError(f"{name} must nest at most {_MAX_X402_EXTRA_DEPTH} levels deep")
        stack.extend((child, depth + 1) for child in children)
