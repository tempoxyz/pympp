"""Session credential validation and state transitions (mppx ``CredentialVerification.ts``).

:func:`validate_credential_payload` checks a credential without changing payment state;
:func:`broadcast_credential_payload` broadcasts its transaction (open, top-up, close) or accepts
its voucher and applies the state transition to the channel store.

Also holds the voucher helpers the channel store leaves to verification:
:func:`load_precompile_channel`, :func:`validate_voucher` and :func:`verify_and_accept_voucher`.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, cast

from pydantic import BaseModel

from mpp._defaults import DEFAULT_TIMEOUT
from mpp._time import now_ms as _now_ms
from mpp.errors import VerificationFailedError
from mpp.methods.tempo._fee_token import settlement_fee_tokens
from mpp.methods.tempo.session import _chain as chain
from mpp.methods.tempo.session._channel import compute_channel_id, resolve_authorized_signer
from mpp.methods.tempo.session._configurable import is_zero_hash
from mpp.methods.tempo.session._protocol import (
    ZERO_ADDRESS,
    ChannelDescriptor,
    ClosePayload,
    OpenPayload,
    SessionCredentialPayload,
    SessionPayload,
    SessionReceipt,
    SignedVoucher,
    TopUpPayload,
    VoucherPayload,
    create_session_receipt,
    parse_uint96_amount,
    uint96,
)
from mpp.methods.tempo.session._voucher import (
    parse_voucher_from_payload,
    verify_close_authorization,
    verify_voucher,
)
from mpp.methods.tempo.session.server._request_state import get_challenge_payment_fields
from mpp.methods.tempo.session.server._schedule import ResolvedSettlementSchedule
from mpp.methods.tempo.session.server._settlement import (
    OnSessionSettlement,
    OnSessionSettlementFailure,
    SessionSettlementContext,
    SessionSettlementFailureContext,
    assert_settlement_sender,
    emit_session_settlement,
    maybe_settle_scheduled,
    report_session_settlement_failure,
)
from mpp.methods.tempo.session.server._store import (
    PENDING_CLOSE_VALIDITY_SECONDS,
    AmountExceedsDepositError,
    ChannelClosedError,
    ChannelNotFoundError,
    ChannelState,
    ChannelStore,
    DeltaTooSmallError,
    InsufficientBalanceError,
    InvalidSignatureError,
    OnChainChannelState,
    StoreChange,
    StoreChannelStore,
    VoucherAcceptance,
    VoucherValidation,
    accept_voucher_state_update,
    check_atomic_update,
    finalize_closed_channel_state,
    insufficient_balance_for_charge,
    is_precompile_state,
    keep_greater,
    mark_pending_close,
    merge_active_on_chain_state,
    normalize_channel_id,
    open_channel_state,
    plan_voucher_acceptance,
    reconcile_expired_pending_close,
    top_up_channel_state,
)

if TYPE_CHECKING:
    import httpx

    from mpp import Challenge
    from mpp.methods.tempo.account import TempoAccount

__all__ = [
    "CredentialContext",
    "CredentialValidation",
    "assert_credential_source_can_spend",
    "assert_credential_source_is_payer",
    "assert_open_credential_covers_request",
    "assert_same_descriptor",
    "assert_voucher_amounts",
    "authorized_signer",
    "broadcast_credential_payload",
    "load_precompile_channel",
    "require_session_credential_payload",
    "validate_channel_descriptor",
    "validate_channel_state",
    "validate_credential_payload",
    "validate_voucher",
    "verify_and_accept_voucher",
]


from mpp.methods.tempo.fee_payer_policy import get_policy
from mpp.methods.tempo.session.server._sponsorship_limit import verified_payer
from mpp.methods.tempo.session.server.sponsorship_limit import (
    LIFECYCLE_SPONSORSHIP_SCOPE,
    SessionSponsorshipLimit,
    SponsorshipExhaustedError,
    default_open_sponsorship_limit,
    reserve_sponsorship,
    reserve_top_up,
)
from mpp.store import AtomicStore


def _same(a: str, b: str) -> bool:
    return a.lower() == b.lower()


def _effective_open_fee_payer(
    fee_payer: TempoAccount | None, serialized_transaction: str
) -> TempoAccount | None:
    """Sponsor an open only for 0x78 envelopes; accept self-paid 0x76 opens unsponsored."""
    if fee_payer is None or chain.is_self_paid_transaction(serialized_transaction):
        return None
    return fee_payer


# --------------------------------------------------------------------------------------------
# Descriptor and state checks
# --------------------------------------------------------------------------------------------


def authorized_signer(descriptor: ChannelDescriptor) -> str:
    """The effective voucher signer of a descriptor: the payer when unset."""
    return resolve_authorized_signer(descriptor)


def assert_same_descriptor(a: ChannelDescriptor, b: ChannelDescriptor) -> None:
    """Check two descriptors identify the same channel."""
    if not (
        _same(a.payer, b.payer)
        and _same(a.payee, b.payee)
        and _same(a.operator, b.operator)
        and _same(a.token, b.token)
        and _same(a.authorized_signer, b.authorized_signer)
        and _same(a.salt, b.salt)
        and _same(a.expiring_nonce_hash, b.expiring_nonce_hash)
    ):
        raise VerificationFailedError("credential descriptor does not match stored channel")


def validate_channel_descriptor(
    descriptor: ChannelDescriptor,
    channel_id: str,
    chain_id: int,
    escrow: str,
    recipient: str,
    currency: str,
    expected_operator: str | None = None,
) -> None:
    """Check a descriptor against its channel ID, the server's destination and token."""
    computed = compute_channel_id(descriptor, chain_id=chain_id, escrow=escrow)
    if not _same(computed, channel_id):
        raise VerificationFailedError("channel descriptor does not match channelId")
    if not _same(descriptor.payee, recipient):
        raise VerificationFailedError("channel descriptor payee does not match server destination")
    if not _same(descriptor.token, currency):
        raise VerificationFailedError("channel descriptor token does not match server token")
    if expected_operator is not None and not _same(descriptor.operator, expected_operator):
        raise VerificationFailedError("channel descriptor operator does not match server operator")


def validate_channel_state(state: OnChainChannelState, amount: int | None = None) -> None:
    """Check on-chain channel state before accepting or charging a credential."""
    if state.deposit == 0:
        raise ChannelNotFoundError("channel not funded on-chain")
    if state.close_requested_at != 0:
        raise ChannelClosedError("channel has a pending close request")
    if amount is not None and state.deposit - state.settled < amount:
        raise InsufficientBalanceError(
            "channel available balance insufficient for requested amount"
        )


def assert_open_credential_covers_request(
    *, cumulative_amount: int, open_deposit: int, request_amount: int
) -> None:
    """Check an opening channel covers the route's requested payment."""
    if open_deposit < request_amount:
        raise VerificationFailedError("open deposit is less than request amount")
    if cumulative_amount < request_amount:
        raise VerificationFailedError("voucher amount is less than request amount")


def _read_source_address(source: str | None, chain_id: int) -> str:
    prefix = f"did:pkh:eip155:{chain_id}:"
    if not source or not source.startswith(prefix):
        raise VerificationFailedError("credential source does not match channel")
    address = source[len(prefix) :]
    if not _ADDRESS_RE.fullmatch(address):
        raise VerificationFailedError("invalid credential source")
    return address


def assert_credential_source_can_spend(
    *, chain_id: int, channel: ChannelState, source: str | None
) -> None:
    """Check the credential source is the channel's payer.

    Voucher signing authority is checked separately: the source names the funding account
    even when a delegated authorized signer signs the vouchers.
    """
    address = _read_source_address(source, chain_id)
    if _same(address, channel.payer):
        return
    raise VerificationFailedError("credential source does not match channel payer")


async def assert_credential_source_is_payer(
    *,
    source: str | None,
    chain_id: int,
    payer: str,
    serialized_transaction: str,
    rpc_url: str,
    client: httpx.AsyncClient | None = None,
) -> None:
    """Bind an opening credential's source to the payer its signed transaction authenticates.

    A credential without a source is accepted. Otherwise the source must be the transaction's
    payer, proven by its signature: a direct signature by the payer, an access key the
    transaction itself authorizes for the payer (for this chain, unexpired and never revoked),
    or an access key
    the payer authorized earlier that is neither revoked nor expired on chain. Multisig (0x05)
    signatures cannot prove the source, as in mppx; such opens must omit it.
    """
    if source is None:
        return
    try:
        address = _read_source_address(source, chain_id)
    except VerificationFailedError:
        address = None
    if address is None or not _same(address, payer):
        raise VerificationFailedError("credential source does not match transaction payer")
    try:
        valid = await _signature_authenticates_payer(
            chain_id=chain_id,
            payer=payer,
            serialized_transaction=serialized_transaction,
            rpc_url=rpc_url,
            client=client,
        )
    except Exception:
        # Unavailable authorization state cannot authenticate a claimed identity.
        valid = False
    if not valid:
        raise VerificationFailedError(
            "credential source is not authenticated by transaction signature"
        )


async def _signature_authenticates_payer(
    *,
    chain_id: int,
    payer: str,
    serialized_transaction: str,
    rpc_url: str,
    client: httpx.AsyncClient | None,
) -> bool:
    from mpp._typing import is_list
    from mpp.methods.tempo.intents import (
        _decode_signed_transaction,  # pyright: ignore[reportPrivateUsage]
    )

    signer = verified_payer(serialized_transaction)
    if signer is None:
        # Like mppx's verifiedPayer, this proves only secp256k1, P256, WebAuthn and keychain
        # signatures, so a multisig (0x05) open that names a source is rejected on purpose.
        return False
    decoded = _decode_signed_transaction(bytes.fromhex(serialized_transaction[2:]))
    if decoded is None:
        return False
    fields, signature, _ = decoded
    if signature[0] not in (0x03, 0x04) or len(signature) == 65:
        return _same(signer, payer)
    if not _same("0x" + signature[1:21].hex(), payer):
        return False
    if len(fields) == 15:
        # verified_payer keys an inline authorization on the account that signed it.
        authorization = fields[13]
        if not is_list(authorization) or len(authorization) != 2:
            return False
        items = authorization[0]
        if not is_list(items) or len(items) < 3 or not isinstance(items[2], bytes):
            return False
        key_chain_id = _rlp_uint(items[0])
        expiry = _rlp_uint(items[3]) if len(items) > 3 else 0
        if not (_same(signer, payer) and key_chain_id in (0, chain_id)):
            return False
        # The chain refuses to authorize a revoked key again, so an earlier revocation makes
        # the payer's authorization unusable. Read the key the authorization names (which
        # verified_payer matched to the keychain signer), not the payer that signed it.
        _, revoked = await _read_access_key(
            rpc_url,
            chain_id=chain_id,
            account=payer,
            access_key="0x" + items[2].hex(),
            client=client,
        )
        return not revoked and (expiry == 0 or expiry > time.time())
    key_expiry, revoked = await _read_access_key(
        rpc_url, chain_id=chain_id, account=payer, access_key=signer, client=client
    )
    # Sampled after the read, so a key that expires while it is read does not pass.
    return not revoked and key_expiry > int(time.time())


def _rlp_uint(value: Any) -> int:
    if not isinstance(value, bytes):
        raise ValueError("expected an RLP integer")
    return int.from_bytes(value, "big")


async def _read_access_key(
    rpc_url: str,
    *,
    chain_id: int,
    account: str,
    access_key: str,
    client: httpx.AsyncClient | None,
) -> tuple[int, bool]:
    """The access key's on-chain expiry and revocation for the account, read from an RPC that
    serves the credential's chain."""
    from eth_abi.abi import decode

    from mpp.methods.tempo.intents import ACCOUNT_KEYCHAIN, GET_KEY_SELECTOR

    data = (
        "0x"
        + GET_KEY_SELECTOR
        + account.lower().removeprefix("0x").zfill(64)
        + access_key.lower().removeprefix("0x").zfill(64)
    )
    rpc_chain_id, result = await asyncio.gather(
        chain._rpc(rpc_url, "eth_chainId", [], client),  # pyright: ignore[reportPrivateUsage]
        chain._rpc(  # pyright: ignore[reportPrivateUsage]
            rpc_url, "eth_call", [{"to": ACCOUNT_KEYCHAIN, "data": data}, "latest"], client
        ),
    )
    if int(str(rpc_chain_id), 16) != chain_id:
        raise ValueError("RPC chain ID does not match the credential's chain")
    _, _, expiry, _, revoked = decode(
        ["uint8", "address", "uint64", "bool", "bool"],
        bytes.fromhex(str(result).removeprefix("0x")),
    )
    return int(expiry), bool(revoked)


# --------------------------------------------------------------------------------------------
# Payload reading
# --------------------------------------------------------------------------------------------

_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_HASH_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_HEX_RE = re.compile(r"^0x[0-9a-fA-F]*$")
_RAW_AMOUNT_RE = re.compile(r"^[0-9]+$")


def _invalid(field_name: str) -> VerificationFailedError:
    return VerificationFailedError(f"invalid session credential {field_name}")


def _read(value: Any, pattern: re.Pattern[str], field_name: str) -> str:
    if isinstance(value, str) and pattern.fullmatch(value):
        return value
    raise _invalid(field_name)


def _read_raw_amount(value: Any, field_name: str) -> str:
    raw = _read(value, _RAW_AMOUNT_RE, field_name)
    # Preserve the wire spelling; only significant digits count toward the uint96 limit.
    if parse_uint96_amount(raw.lstrip("0") or "0") is None:
        raise VerificationFailedError(f"session credential {field_name} outside uint96 bounds")
    return raw


def _read_descriptor(value: Any) -> dict[str, str]:
    if value is None:
        raise VerificationFailedError("descriptor required for TIP-1034 session action")
    if not isinstance(value, dict):
        raise _invalid("payload")
    candidate = cast(dict[str, Any], value)
    return {
        "payer": _read(candidate.get("payer"), _ADDRESS_RE, "descriptor.payer"),
        "payee": _read(candidate.get("payee"), _ADDRESS_RE, "descriptor.payee"),
        "operator": _read(candidate.get("operator"), _ADDRESS_RE, "descriptor.operator"),
        "token": _read(candidate.get("token"), _ADDRESS_RE, "descriptor.token"),
        "salt": _read(candidate.get("salt"), _HASH_RE, "descriptor.salt"),
        "authorizedSigner": _read(
            candidate.get("authorizedSigner"), _ADDRESS_RE, "descriptor.authorizedSigner"
        ),
        "expiringNonceHash": _read(
            candidate.get("expiringNonceHash"), _HASH_RE, "descriptor.expiringNonceHash"
        ),
    }


def _payload_dict(payload: Any) -> dict[str, Any]:
    if isinstance(payload, SessionPayload):
        payload = payload.root
    if isinstance(payload, BaseModel):
        payload = payload.model_dump(mode="json", by_alias=True, exclude_none=True)
    if not isinstance(payload, dict):
        raise _invalid("payload")
    return cast(dict[str, Any], payload)


def require_session_credential_payload(payload: Any) -> SessionCredentialPayload:
    """Validate every action-specific field of a session credential payload, as mppx does.

    Accepts the engine's parsed payload model or its JSON. Amounts must be raw integers and
    the descriptor is required; the channel ID is lowercased.
    """
    candidate = _payload_dict(payload)
    action = candidate.get("action")
    if action not in ("open", "topUp", "voucher", "close"):
        raise VerificationFailedError("invalid session credential action")
    channel_id = normalize_channel_id(_read(candidate.get("channelId"), _HASH_RE, "channelId"))
    if action == "open":
        if candidate.get("type") != "transaction":
            raise _invalid("transaction type")
        data: dict[str, Any] = {
            "action": "open",
            "type": "transaction",
            "channelId": channel_id,
            "transaction": _read(candidate.get("transaction"), _HEX_RE, "transaction"),
            "signature": _read(candidate.get("signature"), _HEX_RE, "signature"),
            "descriptor": _read_descriptor(candidate.get("descriptor")),
            "cumulativeAmount": _read_raw_amount(
                candidate.get("cumulativeAmount"), "cumulativeAmount"
            ),
        }
        if candidate.get("authorizedSigner") is not None:
            data["authorizedSigner"] = _read(
                candidate.get("authorizedSigner"), _ADDRESS_RE, "authorizedSigner"
            )
        return OpenPayload.model_validate(data)
    if action == "topUp":
        if candidate.get("type") != "transaction":
            raise _invalid("transaction type")
        return TopUpPayload.model_validate(
            {
                "action": "topUp",
                "type": "transaction",
                "channelId": channel_id,
                "transaction": _read(candidate.get("transaction"), _HEX_RE, "transaction"),
                "descriptor": _read_descriptor(candidate.get("descriptor")),
                "additionalDeposit": _read_raw_amount(
                    candidate.get("additionalDeposit"), "additionalDeposit"
                ),
            }
        )
    if action == "voucher":
        return VoucherPayload.model_validate(
            {
                "action": "voucher",
                "channelId": channel_id,
                "descriptor": _read_descriptor(candidate.get("descriptor")),
                "cumulativeAmount": _read_raw_amount(
                    candidate.get("cumulativeAmount"), "cumulativeAmount"
                ),
                "signature": _read(candidate.get("signature"), _HEX_RE, "signature"),
            }
        )
    return ClosePayload.model_validate(
        {
            "action": "close",
            "channelId": channel_id,
            "descriptor": _read_descriptor(candidate.get("descriptor")),
            "cumulativeAmount": _read_raw_amount(
                candidate.get("cumulativeAmount"), "cumulativeAmount"
            ),
            "signature": _read(candidate.get("signature"), _HEX_RE, "signature"),
            "closeSignature": _read(candidate.get("closeSignature"), _HEX_RE, "closeSignature"),
        }
    )


def _descriptor(payload: SessionCredentialPayload) -> ChannelDescriptor:
    descriptor = payload.channel_descriptor()
    if descriptor is None:
        raise VerificationFailedError("descriptor required for TIP-1034 session action")
    return descriptor


def _amount(value: str) -> int:
    try:
        return uint96(int(value))
    except ValueError as error:
        raise VerificationFailedError(str(error)) from error


# --------------------------------------------------------------------------------------------
# Voucher helpers (mppx ChannelStore.ts loadPrecompileChannel / validateVoucher /
# verifyAndAcceptVoucher)
# --------------------------------------------------------------------------------------------


async def load_precompile_channel(
    *,
    store: ChannelStore,
    channel_id: str,
    descriptor: ChannelDescriptor,
    chain_id: int,
    escrow: str,
    validate_descriptor: bool = False,
) -> ChannelState:
    """Load a stored precompile channel and check the credential's descriptor matches it.

    Raises:
        ChannelNotFoundError: No channel is stored under ``channel_id``.
        VerificationFailedError: It is not precompile-backed or the descriptor differs.
    """
    channel = await store.get_channel(channel_id)
    if channel is None:
        raise ChannelNotFoundError("channel not found")
    if not is_precompile_state(channel) or channel.descriptor is None:
        raise VerificationFailedError("channel is not precompile-backed")
    assert_same_descriptor(descriptor, channel.descriptor)
    if validate_descriptor:
        validate_channel_descriptor(
            descriptor, channel_id, chain_id, escrow, channel.payee, channel.token
        )
    return channel


def validate_voucher(
    *,
    channel: ChannelState,
    channel_state: OnChainChannelState,
    chain_id: int,
    escrow: str,
    min_voucher_delta: int,
    voucher: SignedVoucher,
    configurable: bool = False,
) -> VoucherValidation:
    """Verify a cumulative voucher against channel state without changing persisted state.

    ``already_accepted`` is set for a voucher equal to the highest accepted one. With
    ``configurable``, a TIP-1166 configurable account voucher is checked against the
    channel's ``opening_commitment``.
    """
    validate_channel_state(channel_state)
    if voucher.cumulative_amount > channel_state.deposit:
        raise AmountExceedsDepositError("voucher amount exceeds on-chain deposit")
    if voucher.cumulative_amount < channel.highest_voucher_amount:
        raise VerificationFailedError(
            "voucher cumulativeAmount must be strictly greater than highest accepted voucher"
        )
    if not verify_voucher(
        escrow,
        chain_id,
        voucher,
        channel.authorized_signer,
        configurable=configurable,
        opening_commitment=channel.opening_commitment,
    ):
        raise InvalidSignatureError("invalid voucher signature")
    if voucher.cumulative_amount <= channel_state.settled:
        raise VerificationFailedError("voucher cumulativeAmount is below on-chain settled amount")
    if voucher.cumulative_amount == channel.highest_voucher_amount:
        return VoucherValidation(already_accepted=True)
    delta = voucher.cumulative_amount - channel.highest_voucher_amount
    if delta < min_voucher_delta:
        raise DeltaTooSmallError(f"voucher delta {delta} below minimum {min_voucher_delta}")
    return VoucherValidation(already_accepted=False)


def assert_voucher_amounts(
    *,
    channel: ChannelState,
    channel_state: OnChainChannelState,
    min_voucher_delta: int,
    voucher: SignedVoucher,
) -> VoucherValidation:
    """Check a voucher's amounts against channel state, without its signature.

    The check can then run inside the store update that accepts the voucher.
    """
    validate_channel_state(channel_state)
    if voucher.cumulative_amount > channel_state.deposit:
        raise AmountExceedsDepositError("voucher amount exceeds on-chain deposit")
    if voucher.cumulative_amount < channel.highest_voucher_amount:
        raise VerificationFailedError(
            "voucher cumulativeAmount must be strictly greater than highest accepted voucher"
        )
    if voucher.cumulative_amount <= channel_state.settled:
        raise VerificationFailedError("voucher cumulativeAmount is below on-chain settled amount")
    if voucher.cumulative_amount == channel.highest_voucher_amount:
        return VoucherValidation(already_accepted=True)
    delta = voucher.cumulative_amount - channel.highest_voucher_amount
    if delta < min_voucher_delta:
        raise DeltaTooSmallError(f"voucher delta {delta} below minimum {min_voucher_delta}")
    return VoucherValidation(already_accepted=False)


async def verify_and_accept_voucher(
    *,
    store: ChannelStore,
    challenge_id: str,
    channel: ChannelState,
    voucher: SignedVoucher,
    channel_state: OnChainChannelState,
    chain_id: int,
    escrow: str,
    min_voucher_delta: int,
    require_advance: bool = False,
    verified_at: int | None = None,
    charge_amount: int | None = None,
    on_charged: Callable[[ChannelState], None] | None = None,
    configurable: bool = False,
) -> SessionReceipt:
    """Verify a voucher and record it as the channel's highest; returns the session receipt.

    With ``require_advance`` a voucher must add new funds (a content request pays with it).
    With ``charge_amount`` the same store update charges its request, and ``on_charged`` gets the
    charged channel; a charge the accepted vouchers do not cover still accepts the voucher, and
    then raises :class:`InsufficientBalanceError`.
    """
    validation = validate_voucher(
        channel=channel,
        channel_state=channel_state,
        chain_id=chain_id,
        escrow=escrow,
        min_voucher_delta=min_voucher_delta,
        voucher=voucher,
        configurable=configurable,
    )
    if validation.already_accepted and require_advance:
        raise DeltaTooSmallError("voucher does not add new funds for this request")
    if validation.already_accepted and charge_amount is None:
        return create_session_receipt(
            challenge_id=challenge_id,
            channel_id=voucher.channel_id,
            accepted_cumulative=channel.highest_voucher_amount,
            spent=channel.spent,
            units=channel.units,
        )
    charged = [False]

    def accept(current: ChannelState | None) -> ChannelState | None:
        if (
            require_advance
            and current is not None
            and voucher.cumulative_amount <= current.highest_voucher_amount
        ):
            raise DeltaTooSmallError("voucher does not add new funds for this request")
        acceptance = plan_voucher_acceptance(
            accepted=accept_voucher_state_update(
                channel_state=channel_state,
                current=current,
                voucher=voucher,
                verified_at=verified_at,
            ),
            charge_amount=charge_amount,
        )
        charged[0] = acceptance.charged
        return acceptance.channel

    updated = await store.update_channel(voucher.channel_id, accept)
    if updated is None:
        raise ChannelNotFoundError("channel not found")
    if charge_amount is not None:
        if not charged[0]:
            raise insufficient_balance_for_charge(updated, charge_amount)
        if on_charged is not None:
            on_charged(updated)
    return create_session_receipt(
        challenge_id=challenge_id,
        channel_id=voucher.channel_id,
        accepted_cumulative=updated.highest_voucher_amount,
        spent=updated.spent,
        units=updated.units,
    )


# --------------------------------------------------------------------------------------------
# Credential context
# --------------------------------------------------------------------------------------------


@dataclass(kw_only=True)
class CredentialContext:
    """Inputs to validate or broadcast one session credential.

    ``last_on_chain_verified`` (channel ID to Unix ms of the last successful on-chain read) is
    shared across a method's credentials; ``channel_state_ttl`` (ms) bounds how long a
    non-mutating validation trusts it. ``voucher_state_max_age`` (ms) lets a voucher be accepted
    against on-chain state verified that recently while a fresh read finishes in the background.
    ``charge_amount`` charges a voucher's request in the store update that accepts it, and
    ``on_charged`` gets the charged channel.
    """

    challenge: Challenge
    payload: SessionCredentialPayload
    chain_id: int
    escrow: str
    rpc_url: str
    store: ChannelStore
    account: TempoAccount | None = None
    http_client: httpx.AsyncClient | None = None
    channel_state_ttl: int = 5_000
    credential_source: str | None = None
    expected_operator: str | None = None
    fee_payer: TempoAccount | None = None
    fee_payer_policy: Mapping[str, int] | None = None
    fee_token: str | None = None
    top_up_sponsorship_limit: SessionSponsorshipLimit | None = None
    last_on_chain_verified: dict[str, int] = field(default_factory=dict[str, int])
    min_voucher_delta: int = 0
    configurable_vouchers: bool = False
    """Accept TIP-1166 configurable account (0x05) voucher signatures."""
    opening_commitments: dict[str, str] = field(default_factory=dict[str, str])
    """TIP-1166 opening commitments looked up on chain, by lowercase channel ID."""
    on_session_settlement: OnSessionSettlement | None = None
    on_session_settlement_failure: OnSessionSettlementFailure | None = None
    require_voucher_advance: bool = False
    allow_pending_close: bool = False
    voucher_state_max_age: int = 0
    charge_amount: int | None = None
    on_charged: Callable[[ChannelState], None] | None = None


@dataclass(frozen=True, slots=True)
class CredentialValidation:
    """Result of a non-mutating credential validation."""

    action: str
    channel_id: str


def _allowed_fee_tokens(currency: str, fee_token: str | None) -> list[str]:
    """The advertised fee token, while still accepting fees paid in the channel currency."""
    if fee_token is None or _same(fee_token, currency):
        return [currency]
    return [fee_token, currency]


async def _resolve_voucher_channel_state(
    context: CredentialContext, channel_id: str, channel: ChannelState | None, *, force: bool
) -> OnChainChannelState:
    verified = context.last_on_chain_verified
    refresh = force or _now_ms() - verified.get(channel_id, 0) > context.channel_state_ttl
    if refresh:
        state = await chain.get_channel_state(
            context.rpc_url, channel_id, escrow=context.escrow, client=context.http_client
        )
        if state.close_requested_at != 0 or state.deposit == 0:
            verified.pop(channel_id, None)
        else:
            verified[channel_id] = _now_ms()
        return state
    if channel is None:
        raise ChannelNotFoundError("channel not found")
    return _stored_channel_state(channel)


_ZERO_COMMITMENT = "0x" + "00" * 32


async def _with_opening_commitment(
    context: CredentialContext,
    channel: ChannelState,
    voucher: SignedVoucher,
    *,
    persist: bool = True,
) -> ChannelState:
    """channel with its TIP-1166 opening commitment, resolved on chain when unknown.

    A channel stored without one (its open receipt was not seen here, or the record predates
    the field) has a zero opening commitment when its signer has no config commitment now.
    Otherwise the escrow's verifyVoucher view must accept voucher, and the commitment is the
    one (zero or the salt) under which voucher verifies here. It is stored only when exactly
    one does, so a primitive voucher is never accepted on a channel the escrow bound to a
    configurable account. With persist false (advisory validation) neither the store nor the
    cache changes.
    """
    if channel.opening_commitment is not None or channel.descriptor is None:
        return channel
    key = channel.channel_id.lower()
    commitment = context.opening_commitments.get(key)
    if commitment is not None:
        return replace(channel, opening_commitment=commitment)
    descriptor = channel.descriptor
    signer = authorized_signer(descriptor)
    # Check locally first, so a forged voucher costs no RPC.
    candidates = [
        candidate
        for candidate in dict.fromkeys((_ZERO_COMMITMENT, descriptor.salt.lower()))
        if verify_voucher(
            context.escrow,
            context.chain_id,
            voucher,
            signer,
            configurable=context.configurable_vouchers,
            opening_commitment=candidate,
        )
    ]
    if not candidates:
        raise InvalidSignatureError("invalid voucher signature")
    on_chain = await chain.get_config_commitment(
        context.rpc_url, signer, client=context.http_client
    )
    if is_zero_hash(on_chain):
        # A config commitment is never removed, so the signer had none at open either.
        candidates = [_ZERO_COMMITMENT]
    else:
        if not await chain.verify_voucher_on_chain(
            context.rpc_url,
            descriptor,
            voucher.cumulative_amount,
            voucher.signature,
            escrow=context.escrow,
            client=context.http_client,
        ):
            raise InvalidSignatureError("invalid voucher signature")
        if len(candidates) > 1:
            # Both fit this voucher; the escrow accepted it, so check the next one again.
            return replace(channel, opening_commitment=candidates[0])
    commitment = candidates[0]
    if not persist:
        return replace(channel, opening_commitment=commitment)
    context.opening_commitments[key] = commitment
    resolved = commitment

    def store(current: ChannelState | None) -> ChannelState | None:
        if current is None or current.opening_commitment is not None:
            return current
        return replace(current, opening_commitment=resolved)

    await context.store.update_channel(channel.channel_id, store)
    return replace(channel, opening_commitment=commitment)


def _stored_channel_state(channel: ChannelState) -> chain.ChannelState:
    return chain.ChannelState(
        deposit=uint96(channel.deposit),
        settled=uint96(channel.settled_on_chain),
        close_requested_at=channel.close_requested_at,
    )


def _can_use_stored_channel_state(
    context: CredentialContext, channel: ChannelState, voucher: SignedVoucher
) -> bool:
    """Whether a voucher may be checked against the stored channel instead of a chain read.

    A payer can withdraw only after the escrow's close grace period, so a voucher within the
    deposit of recently verified open state stays settleable while a fresh read finishes.
    """
    max_age = context.voucher_state_max_age
    verified_at = max(
        context.last_on_chain_verified.get(voucher.channel_id, 0),
        channel.on_chain_verified_at or 0,
    )
    return (
        max_age > 0
        and channel.close_requested_at == 0
        and _now_ms() - verified_at <= max_age
        and voucher.cumulative_amount <= channel.deposit
    )


# --------------------------------------------------------------------------------------------
# Validation
# --------------------------------------------------------------------------------------------


async def validate_credential_payload(context: CredentialContext) -> CredentialValidation:
    """Validate every action-specific invariant of a credential without changing state."""
    payload = context.payload
    if isinstance(payload, OpenPayload):
        await _validate_open(context, payload)
    elif isinstance(payload, TopUpPayload):
        await _validate_top_up(context, payload)
    elif isinstance(payload, VoucherPayload):
        await _validate_voucher(context, payload)
    else:
        await _validate_close(context, payload)
    return CredentialValidation(payload.action, normalize_channel_id(payload.channel_id))


def _expected_operator(context: CredentialContext) -> str:
    return context.expected_operator or ZERO_ADDRESS


async def _validate_open(context: CredentialContext, payload: OpenPayload) -> None:
    request = get_challenge_payment_fields(context.challenge)
    operator = _expected_operator(context)
    cumulative = _amount(payload.cumulative_amount)
    descriptor = _descriptor(payload)
    if payload.authorized_signer is not None and not _same(
        payload.authorized_signer, descriptor.authorized_signer
    ):
        raise VerificationFailedError("credential authorizedSigner does not match descriptor")
    channel_id = normalize_channel_id(payload.channel_id)
    validate_channel_descriptor(
        descriptor,
        channel_id,
        context.chain_id,
        context.escrow,
        request.recipient,
        request.currency,
        operator,
    )
    open_fee_payer = _effective_open_fee_payer(context.fee_payer, payload.transaction)
    validated = chain.validate_open_credential_transaction(
        serialized_transaction=payload.transaction,
        chain_id=context.chain_id,
        escrow_contract=context.escrow,
        expected_authorized_signer=descriptor.authorized_signer,
        expected_channel_id=channel_id,
        expected_currency=request.currency,
        expected_expiring_nonce_hash=descriptor.expiring_nonce_hash,
        expected_operator=operator,
        expected_payee=request.recipient,
        expected_payer=descriptor.payer,
        fee_payer=open_fee_payer,
        fee_payer_policy=context.fee_payer_policy,
        allowed_fee_tokens=_allowed_fee_tokens(request.currency, context.fee_token),
        challenge_expires=context.challenge.expires,
    )
    await _check_open_voucher(
        context,
        transaction=payload.transaction,
        channel_id=channel_id,
        cumulative=cumulative,
        signature=payload.signature,
        validated=validated,
        descriptor=descriptor,
        request_amount=request.amount,
        expected_commitment=await _expected_opening_commitment(
            context,
            validated.descriptor,
            SignedVoucher(
                channel_id=channel_id, cumulative_amount=cumulative, signature=payload.signature
            ),
        ),
    )
    await chain.simulate_credential_transaction(
        context.rpc_url,
        validated.transaction,
        fee_payer=open_fee_payer,
        client=context.http_client,
    )


async def _check_open_voucher(
    context: CredentialContext,
    *,
    transaction: str,
    channel_id: str,
    cumulative: int,
    signature: str,
    validated: chain.ValidatedOpenTransaction,
    descriptor: ChannelDescriptor,
    request_amount: int,
    expected_commitment: str,
) -> None:
    assert_open_credential_covers_request(
        cumulative_amount=cumulative,
        open_deposit=validated.open_deposit,
        request_amount=request_amount,
    )
    assert_same_descriptor(validated.descriptor, descriptor)
    await assert_credential_source_is_payer(
        source=context.credential_source,
        chain_id=context.chain_id,
        payer=validated.descriptor.payer,
        serialized_transaction=transaction,
        rpc_url=context.rpc_url,
        client=context.http_client,
    )
    if cumulative > validated.open_deposit:
        raise AmountExceedsDepositError("voucher amount exceeds open deposit")
    voucher = SignedVoucher(
        channel_id=channel_id, cumulative_amount=cumulative, signature=signature
    )
    # TIP-1166: the open makes the signer's current config commitment the channel's opening
    # commitment (it requires salt == commitment), so the voucher is checked against it before
    # the server co-signs or broadcasts. The open's receipt rechecks it (_check_open_commitment).
    if not verify_voucher(
        context.escrow,
        context.chain_id,
        voucher,
        authorized_signer(validated.descriptor),
        configurable=context.configurable_vouchers,
        opening_commitment=expected_commitment,
    ):
        raise InvalidSignatureError("invalid voucher signature")


async def _expected_opening_commitment(
    context: CredentialContext, descriptor: ChannelDescriptor, voucher: SignedVoucher
) -> str:
    """The opening commitment an open of descriptor would record now (TIP-1166).

    From T15 a signer with a config commitment can only open with it as salt, which becomes
    the channel's opening commitment; any other signer's channel opens with a zero one. It is
    read whether or not configurable vouchers are accepted, so a primitive voucher from a
    signer that adopted a configuration fails before the open is sponsored or broadcast. A
    commitment never returns to zero, and one that changes before inclusion reverts the open.
    """
    if is_zero_hash(descriptor.salt):
        return _ZERO_COMMITMENT
    # Check locally first, so a forged voucher costs no RPC.
    signer = authorized_signer(descriptor)
    if not any(
        verify_voucher(
            context.escrow,
            context.chain_id,
            voucher,
            signer,
            configurable=context.configurable_vouchers,
            opening_commitment=candidate,
        )
        for candidate in (_ZERO_COMMITMENT, descriptor.salt)
    ):
        raise InvalidSignatureError("invalid voucher signature")
    commitment = await chain.get_config_commitment(
        context.rpc_url, signer, client=context.http_client
    )
    if is_zero_hash(commitment):
        return _ZERO_COMMITMENT
    if not _same(commitment, descriptor.salt):
        raise VerificationFailedError(
            "descriptor salt is not the voucher signer's configuration commitment"
        )
    return commitment.lower()


def _check_open_commitment(
    context: CredentialContext,
    *,
    channel_id: str,
    cumulative: int,
    signature: str,
    descriptor: ChannelDescriptor,
    opening_commitment: str | None,
) -> None:
    """Recheck an open's voucher against the opening commitment its receipt cached (TIP-1166)."""
    voucher = SignedVoucher(
        channel_id=channel_id, cumulative_amount=cumulative, signature=signature
    )
    if not verify_voucher(
        context.escrow,
        context.chain_id,
        voucher,
        authorized_signer(descriptor),
        configurable=context.configurable_vouchers,
        opening_commitment=opening_commitment,
    ):
        raise InvalidSignatureError(
            "invalid voucher signature for the channel's opening commitment"
        )


async def _validate_top_up(context: CredentialContext, payload: TopUpPayload) -> None:
    request = get_challenge_payment_fields(context.challenge)
    additional = _amount(payload.additional_deposit)
    descriptor = _descriptor(payload)
    channel_id = normalize_channel_id(payload.channel_id)
    validate_channel_descriptor(
        descriptor,
        channel_id,
        context.chain_id,
        context.escrow,
        request.recipient,
        request.currency,
        _expected_operator(context),
    )
    channel = await load_precompile_channel(
        store=context.store,
        channel_id=channel_id,
        descriptor=descriptor,
        chain_id=context.chain_id,
        escrow=context.escrow,
        validate_descriptor=True,
    )
    if context.credential_source is not None:
        assert_credential_source_can_spend(
            chain_id=context.chain_id, channel=channel, source=context.credential_source
        )
    assert channel.descriptor is not None
    validated = chain.validate_top_up_credential_transaction(
        serialized_transaction=payload.transaction,
        additional_deposit=additional,
        chain_id=context.chain_id,
        descriptor=channel.descriptor,
        escrow_contract=context.escrow,
        expected_channel_id=channel_id,
        expected_currency=request.currency,
        fee_payer=context.fee_payer,
        fee_payer_policy=context.fee_payer_policy,
        allowed_fee_tokens=_allowed_fee_tokens(request.currency, context.fee_token),
        challenge_expires=context.challenge.expires,
    )
    validate_channel_state(
        await chain.get_channel_state(
            context.rpc_url, channel_id, escrow=context.escrow, client=context.http_client
        )
    )
    await chain.simulate_credential_transaction(
        context.rpc_url,
        validated.transaction,
        fee_payer=context.fee_payer,
        client=context.http_client,
    )


def _parse_voucher(payload: VoucherPayload | ClosePayload, channel_id: str) -> SignedVoucher:
    try:
        return parse_voucher_from_payload(channel_id, payload.cumulative_amount, payload.signature)
    except ValueError as error:
        raise VerificationFailedError(str(error)) from error


async def _validate_voucher(context: CredentialContext, payload: VoucherPayload) -> None:
    request = get_challenge_payment_fields(context.challenge)
    channel_id = normalize_channel_id(payload.channel_id)
    voucher = _parse_voucher(payload, channel_id)
    descriptor = _descriptor(payload)
    validate_channel_descriptor(
        descriptor,
        channel_id,
        context.chain_id,
        context.escrow,
        request.recipient,
        request.currency,
        _expected_operator(context),
    )
    channel = await load_precompile_channel(
        store=context.store,
        channel_id=channel_id,
        descriptor=descriptor,
        chain_id=context.chain_id,
        escrow=context.escrow,
        validate_descriptor=True,
    )
    assert_credential_source_can_spend(
        chain_id=context.chain_id, channel=channel, source=context.credential_source
    )
    if channel.finalized:
        raise ChannelClosedError("channel is finalized")
    channel = await _with_opening_commitment(context, channel, voucher, persist=False)
    state = (
        _stored_channel_state(channel)
        if _can_use_stored_channel_state(context, channel, voucher)
        else await _resolve_voucher_channel_state(context, channel_id, channel, force=False)
    )
    if context.allow_pending_close and state.close_requested_at != 0:
        return
    validate_voucher(
        channel=channel,
        channel_state=state,
        chain_id=context.chain_id,
        escrow=context.escrow,
        min_voucher_delta=context.min_voucher_delta,
        voucher=voucher,
        configurable=context.configurable_vouchers,
    )


async def _close_authorized(
    context: CredentialContext, channel: ChannelState, authorization: SignedVoucher
) -> bool:
    """Whether a close authorization is signed by the channel's voucher signer or its payer.

    The voucher signer follows the voucher rules (TIP-1166 signatures and the opening
    commitment). A payer distinct from the voucher signer signs with its root key, which
    counts only while the payer has no config commitment, as mppx does: an account that
    registered a config has retired its root key. A failed read raises, as it does for
    vouchers, so the close is rejected as a server error rather than a bad signature.
    """
    if verify_close_authorization(
        context.escrow,
        context.chain_id,
        authorization,
        [channel.authorized_signer],
        configurable=context.configurable_vouchers,
        opening_commitment=channel.opening_commitment,
    ):
        return True
    if channel.payer.lower() == channel.authorized_signer.lower():
        return False
    if not verify_close_authorization(
        context.escrow, context.chain_id, authorization, [channel.payer]
    ):
        return False
    commitment = await chain.get_config_commitment(
        context.rpc_url, channel.payer, client=context.http_client
    )
    return is_zero_hash(commitment)


async def _check_close(
    context: CredentialContext, payload: ClosePayload, *, persist: bool = True
) -> tuple[ChannelState, chain.ChannelState, int, int, str]:
    """Shared close checks; returns (channel, state, cumulative, capture, channel_id)."""
    request = get_challenge_payment_fields(context.challenge)
    cumulative = _amount(payload.cumulative_amount)
    channel_id = normalize_channel_id(payload.channel_id)
    descriptor = _descriptor(payload)
    validate_channel_descriptor(
        descriptor,
        channel_id,
        context.chain_id,
        context.escrow,
        request.recipient,
        request.currency,
        _expected_operator(context),
    )
    channel = await load_precompile_channel(
        store=context.store,
        channel_id=channel_id,
        descriptor=descriptor,
        chain_id=context.chain_id,
        escrow=context.escrow,
    )
    if context.credential_source is not None:
        assert_credential_source_can_spend(
            chain_id=context.chain_id, channel=channel, source=context.credential_source
        )
    channel = await _with_opening_commitment(
        context,
        channel,
        SignedVoucher(
            channel_id=channel_id, cumulative_amount=cumulative, signature=payload.signature
        ),
        persist=persist,
    )
    authorization = SignedVoucher(
        channel_id=channel_id, cumulative_amount=cumulative, signature=payload.close_signature
    )
    if not await _close_authorized(context, channel, authorization):
        raise InvalidSignatureError("invalid close authorization signature")
    if channel.finalized:
        raise ChannelClosedError("channel is already finalized")
    state = await chain.get_channel_state(
        context.rpc_url, channel_id, escrow=context.escrow, client=context.http_client
    )
    if state.close_requested_at != 0:
        raise ChannelClosedError("channel has a pending close request")
    if state.deposit == 0 and (cumulative != 0 or channel.spent != 0):
        raise ChannelClosedError("channel deposit is zero (settled)")
    if cumulative < channel.spent:
        raise VerificationFailedError(f"close voucher amount must be >= {channel.spent} (spent)")
    if cumulative < state.settled:
        raise VerificationFailedError(
            f"close voucher amount must be >= {state.settled} (on-chain settled)"
        )
    voucher = SignedVoucher(
        channel_id=channel_id, cumulative_amount=cumulative, signature=payload.signature
    )
    if not verify_voucher(
        context.escrow,
        context.chain_id,
        voucher,
        channel.authorized_signer,
        configurable=context.configurable_vouchers,
        opening_commitment=channel.opening_commitment,
    ):
        raise InvalidSignatureError("invalid voucher signature")
    capture = uint96(max(channel.spent, state.settled))
    if capture > state.deposit:
        raise AmountExceedsDepositError("close capture amount exceeds on-chain deposit")
    return channel, state, cumulative, capture, channel_id


async def _validate_close(context: CredentialContext, payload: ClosePayload) -> None:
    channel, _, _, _, channel_id = await _check_close(context, payload, persist=False)
    assert_settlement_sender(
        operation="close",
        channel_id=channel_id,
        operator=channel.operator or ZERO_ADDRESS,
        payee=channel.payee,
        sender=context.account.address if context.account is not None else None,
    )


# --------------------------------------------------------------------------------------------
# Broadcast
# --------------------------------------------------------------------------------------------

_REFRESH_ON_CHAIN_CACHE = {"open": True, "topUp": True, "voucher": False, "close": False}


async def broadcast_credential_payload(context: CredentialContext) -> SessionReceipt:
    """Broadcast a validated credential and apply its state transition; returns its receipt."""
    payload = context.payload
    if isinstance(payload, OpenPayload):
        receipt = await _handle_open(context, payload)
    elif isinstance(payload, TopUpPayload):
        receipt = await _handle_top_up(context, payload)
    elif isinstance(payload, VoucherPayload):
        receipt = await _handle_voucher(context, payload)
    else:
        receipt = await _handle_close(context, payload)
    if _REFRESH_ON_CHAIN_CACHE[payload.action]:
        context.last_on_chain_verified[receipt.channel_id] = _now_ms()
    return receipt


def _top_up_sponsorship_limit(context: CredentialContext) -> SessionSponsorshipLimit:
    return context.top_up_sponsorship_limit or SessionSponsorshipLimit()


def _open_sponsorship_limit(context: CredentialContext) -> SessionSponsorshipLimit:
    return context.top_up_sponsorship_limit or default_open_sponsorship_limit()


def _sponsorship_budget_store(
    context: CredentialContext, *, limit: SessionSponsorshipLimit, action: str
) -> AtomicStore:
    budget_store = limit.store
    if budget_store is None and isinstance(context.store, StoreChannelStore):
        candidate = context.store.store
        if isinstance(candidate, AtomicStore):
            budget_store = candidate
    if budget_store is None:
        raise VerificationFailedError(f"Sponsored {action} require a shared atomic store")
    return budget_store


async def _handle_open(context: CredentialContext, payload: OpenPayload) -> SessionReceipt:
    request = get_challenge_payment_fields(context.challenge)
    operator = _expected_operator(context)
    cumulative = _amount(payload.cumulative_amount)
    descriptor = _descriptor(payload)
    if payload.authorized_signer is not None and not _same(
        payload.authorized_signer, descriptor.authorized_signer
    ):
        raise VerificationFailedError("credential authorizedSigner does not match descriptor")
    channel_id = normalize_channel_id(payload.channel_id)
    validate_channel_descriptor(
        descriptor,
        channel_id,
        context.chain_id,
        context.escrow,
        request.recipient,
        request.currency,
        operator,
    )

    expected_commitment = await _expected_opening_commitment(
        context,
        descriptor,
        SignedVoucher(
            channel_id=channel_id, cumulative_amount=cumulative, signature=payload.signature
        ),
    )

    prepared_open: list[tuple[str, str, bool]] = []

    async def before_broadcast(prepared: chain.ValidatedOpenTransaction) -> None:
        await _check_open_voucher(
            context,
            transaction=payload.transaction,
            channel_id=channel_id,
            cumulative=cumulative,
            signature=payload.signature,
            validated=prepared,
            descriptor=descriptor,
            request_amount=request.amount,
            expected_commitment=expected_commitment,
        )
        prepared_open.append(
            (
                prepared.descriptor.payer,
                prepared.expiring_nonce_hash,
                prepared.transaction.has_key_authorization,
            )
        )

    await check_atomic_update(context.store, channel_id)
    open_fee_payer = _effective_open_fee_payer(context.fee_payer, payload.transaction)
    before_send: Callable[[], Awaitable[None]] | None = None
    if open_fee_payer is not None:
        limit = _open_sponsorship_limit(context)
        budget_store = _sponsorship_budget_store(context, limit=limit, action="opens")
        sponsor = open_fee_payer.address

        async def reserve() -> None:
            payer, transaction_id, has_key_authorization = prepared_open[-1]
            await reserve_sponsorship(
                limit=limit,
                store=budget_store,
                chain_id=context.chain_id,
                sponsor=sponsor,
                payer=payer,
                maximum_fee=get_policy(
                    context.chain_id,
                    context.fee_payer_policy,
                    has_key_authorization=has_key_authorization,
                ).max_total_fee,
                transaction_id=transaction_id,
                scope=LIFECYCLE_SPONSORSHIP_SCOPE,
            )

        before_send = reserve
    result = await chain.broadcast_open_transaction(
        context.rpc_url,
        serialized_transaction=payload.transaction,
        chain_id=context.chain_id,
        escrow_contract=context.escrow,
        expected_authorized_signer=descriptor.authorized_signer,
        expected_channel_id=channel_id,
        expected_currency=request.currency,
        expected_expiring_nonce_hash=descriptor.expiring_nonce_hash,
        expected_operator=operator,
        expected_payee=request.recipient,
        expected_payer=descriptor.payer,
        fee_payer=open_fee_payer,
        fee_payer_policy=context.fee_payer_policy,
        allowed_fee_tokens=_allowed_fee_tokens(request.currency, context.fee_token),
        challenge_expires=context.challenge.expires,
        before_broadcast=before_broadcast,
        client=context.http_client,
        before_sponsor_exposure=before_send,
    )
    assert_same_descriptor(result.descriptor, descriptor)
    validate_channel_state(result.state, request.amount)
    # The receipt settles the opening commitment: the open's voucher follows the same rules as
    # every later voucher (a primitive one fails once the escrow cached a commitment).
    opening_commitment = result.opening_commitment or _ZERO_COMMITMENT
    _check_open_commitment(
        context,
        channel_id=channel_id,
        cumulative=cumulative,
        signature=payload.signature,
        descriptor=result.descriptor,
        opening_commitment=opening_commitment,
    )
    context.opening_commitments[channel_id.lower()] = opening_commitment

    def update(current: ChannelState | None) -> ChannelState | None:
        if (
            context.require_voucher_advance
            and current is not None
            and cumulative <= current.highest_voucher_amount
        ):
            raise DeltaTooSmallError("voucher does not add new funds for this request")
        return open_channel_state(
            authorized_signer=authorized_signer(result.descriptor),
            chain_id=context.chain_id,
            channel_id=channel_id,
            current=current,
            descriptor=result.descriptor,
            escrow=context.escrow,
            expiring_nonce_hash=result.expiring_nonce_hash,
            cumulative_amount=cumulative,
            signature=payload.signature,
            state=result.state,
            opening_commitment=opening_commitment,
        )

    updated = await context.store.update_channel(channel_id, update)
    if updated is None:
        raise VerificationFailedError("failed to create channel")
    return create_session_receipt(
        challenge_id=context.challenge.id,
        channel_id=channel_id,
        accepted_cumulative=updated.highest_voucher_amount,
        spent=updated.spent,
        units=updated.units,
        tx_hash=result.tx_hash,
    )


async def _handle_top_up(context: CredentialContext, payload: TopUpPayload) -> SessionReceipt:
    request = get_challenge_payment_fields(context.challenge)
    additional = _amount(payload.additional_deposit)
    descriptor = _descriptor(payload)
    channel_id = normalize_channel_id(payload.channel_id)
    validate_channel_descriptor(
        descriptor,
        channel_id,
        context.chain_id,
        context.escrow,
        request.recipient,
        request.currency,
        _expected_operator(context),
    )
    channel = await load_precompile_channel(
        store=context.store,
        channel_id=channel_id,
        descriptor=descriptor,
        chain_id=context.chain_id,
        escrow=context.escrow,
        validate_descriptor=True,
    )
    if context.credential_source is not None:
        assert_credential_source_can_spend(
            chain_id=context.chain_id, channel=channel, source=context.credential_source
        )
    assert channel.descriptor is not None
    await check_atomic_update(context.store, channel_id)
    before_send: Callable[[], Awaitable[None]] | None = None
    if context.fee_payer is not None:
        validated = chain.validate_top_up_credential_transaction(
            serialized_transaction=payload.transaction,
            additional_deposit=additional,
            chain_id=context.chain_id,
            descriptor=channel.descriptor,
            escrow_contract=context.escrow,
            expected_channel_id=channel_id,
            expected_currency=request.currency,
            fee_payer=context.fee_payer,
            fee_payer_policy=context.fee_payer_policy,
            allowed_fee_tokens=_allowed_fee_tokens(request.currency, context.fee_token),
            challenge_expires=context.challenge.expires,
        )
        if validated.transaction.sender.lower() != channel.descriptor.payer.lower():
            raise VerificationFailedError("Sponsored top-ups must be signed by the channel payer")
        limit = _top_up_sponsorship_limit(context)
        budget_store = _sponsorship_budget_store(context, limit=limit, action="top-ups")
        sponsor = context.fee_payer.address
        payer = channel.descriptor.payer

        async def reserve() -> None:
            await reserve_top_up(
                limit=limit,
                store=budget_store,
                chain_id=context.chain_id,
                sponsor=sponsor,
                payer=payer,
                maximum_fee=get_policy(
                    context.chain_id,
                    context.fee_payer_policy,
                    has_key_authorization=validated.transaction.has_key_authorization,
                ).max_total_fee,
                transaction_id=chain.expiring_nonce_hash(
                    payload.transaction, payer, fee_payer=True
                ),
            )

        before_send = reserve
    result = await chain.broadcast_top_up_transaction(
        context.rpc_url,
        serialized_transaction=payload.transaction,
        additional_deposit=additional,
        chain_id=context.chain_id,
        descriptor=channel.descriptor,
        escrow_contract=context.escrow,
        expected_channel_id=channel_id,
        expected_currency=request.currency,
        fee_payer=context.fee_payer,
        fee_payer_policy=context.fee_payer_policy,
        allowed_fee_tokens=_allowed_fee_tokens(request.currency, context.fee_token),
        challenge_expires=context.challenge.expires,
        client=context.http_client,
        before_sponsor_exposure=before_send,
    )
    validate_channel_state(result.state)
    updated = await context.store.update_channel(
        channel_id, lambda current: top_up_channel_state(current=current, state=result.state)
    )
    source = updated or channel
    return create_session_receipt(
        challenge_id=context.challenge.id,
        channel_id=channel_id,
        accepted_cumulative=source.highest_voucher_amount,
        spent=source.spent,
        units=source.units,
        tx_hash=result.tx_hash,
    )


async def _record_pending_close(
    context: CredentialContext, channel_id: str, state: OnChainChannelState
) -> None:
    """Persist a pending close seen on chain and settle while the payee still can."""

    def update(current: ChannelState | None) -> ChannelState | None:
        if current is None:
            return current
        return replace(
            current,
            settled_on_chain=keep_greater(current.settled_on_chain, state.settled),
            close_requested_at=keep_greater(current.close_requested_at, state.close_requested_at),
        )

    closing = await context.store.update_channel(channel_id, update)
    if closing is not None and not closing.finalized and state.deposit > 0:
        await maybe_settle_scheduled(
            channel=closing,
            schedule=ResolvedSettlementSchedule(),
            store=context.store,
            account=context.account,
            rpc_url=context.rpc_url,
            http_client=context.http_client,
            fee_payer=context.fee_payer,
            fee_payer_policy=context.fee_payer_policy,
            fee_token=context.fee_token,
            on_session_settlement=context.on_session_settlement,
            on_session_settlement_failure=context.on_session_settlement_failure,
        )


async def _handle_voucher(context: CredentialContext, payload: VoucherPayload) -> SessionReceipt:
    request = get_challenge_payment_fields(context.challenge)
    channel_id = normalize_channel_id(payload.channel_id)
    voucher = _parse_voucher(payload, channel_id)
    descriptor = _descriptor(payload)
    validate_channel_descriptor(
        descriptor,
        channel_id,
        context.chain_id,
        context.escrow,
        request.recipient,
        request.currency,
        _expected_operator(context),
    )
    max_age = context.voucher_state_max_age
    # The on-chain read does not depend on the stored channel, so it overlaps the store read;
    # store errors still take precedence.
    reads: list[_OnChainRead] = []

    def read_channel_state() -> _OnChainRead:
        if not reads:
            started_at = _now_ms()
            state = asyncio.ensure_future(
                _resolve_voucher_channel_state(context, channel_id, None, force=True)
            )
            reads.append(_OnChainRead(started_at, state))
        return reads[0]

    recently_read = max_age > 0 and _now_ms() - context.last_on_chain_verified.get(
        channel_id, 0
    ) <= min(context.channel_state_ttl, max_age)
    if not recently_read:
        read_channel_state()
    try:
        loaded = await _accept_or_load_voucher_channel(context, channel_id, voucher, descriptor)
    except BaseException:
        for read in reads:
            read.state.cancel()
            with contextlib.suppress(BaseException):
                await read.state
        raise
    if isinstance(loaded, SessionReceipt) or _can_use_stored_channel_state(
        context, loaded, voucher
    ):
        if reads:
            _record_on_chain_read_in_background(context, channel_id, reads[0])
        if isinstance(loaded, SessionReceipt):
            return loaded
        return await verify_and_accept_voucher(
            store=context.store,
            challenge_id=context.challenge.id,
            channel=loaded,
            voucher=voucher,
            channel_state=_stored_channel_state(loaded),
            chain_id=context.chain_id,
            escrow=context.escrow,
            min_voucher_delta=context.min_voucher_delta,
            require_advance=context.require_voucher_advance,
            charge_amount=context.charge_amount,
            on_charged=context.on_charged,
            configurable=context.configurable_vouchers,
        )
    channel = loaded
    read = read_channel_state()
    state = await read.state
    reconciled = channel
    if channel.close_requested_at != 0:
        now = int(time.time())
        reconciled = (
            await context.store.update_channel(
                channel_id,
                lambda current: reconcile_expired_pending_close(
                    current=current, now=now, state=state
                ),
            )
            or channel
        )
    if state.close_requested_at != 0:
        await _record_pending_close(context, channel_id, state)
        raise ChannelClosedError("channel has a pending close request")
    reconciled = await _with_opening_commitment(context, reconciled, voucher)
    return await verify_and_accept_voucher(
        store=context.store,
        challenge_id=context.challenge.id,
        channel=reconciled,
        voucher=voucher,
        channel_state=state,
        chain_id=context.chain_id,
        escrow=context.escrow,
        min_voucher_delta=context.min_voucher_delta,
        require_advance=context.require_voucher_advance,
        verified_at=read.started_at,
        charge_amount=context.charge_amount,
        on_charged=context.on_charged,
        configurable=context.configurable_vouchers,
    )


async def _accept_or_load_voucher_channel(
    context: CredentialContext,
    channel_id: str,
    voucher: SignedVoucher,
    descriptor: ChannelDescriptor,
) -> SessionReceipt | ChannelState:
    """The receipt of a voucher accepted in one store update, or else its checked channel."""
    if context.voucher_state_max_age > 0 and isinstance(context.store, StoreChannelStore):
        receipt = await _accept_voucher_in_one_update(context, context.store, voucher, descriptor)
        if receipt is not None:
            return receipt
    channel = await load_precompile_channel(
        store=context.store,
        channel_id=channel_id,
        descriptor=descriptor,
        chain_id=context.chain_id,
        escrow=context.escrow,
        validate_descriptor=True,
    )
    assert_credential_source_can_spend(
        chain_id=context.chain_id, channel=channel, source=context.credential_source
    )
    if channel.finalized:
        raise ChannelClosedError("channel is finalized")
    return await _with_opening_commitment(context, channel, voucher)


async def _accept_voucher_in_one_update(
    context: CredentialContext,
    store: StoreChannelStore,
    voucher: SignedVoucher,
    descriptor: ChannelDescriptor,
) -> SessionReceipt | None:
    """Accept a voucher, and charge its request, in one store update with no separate read.

    The update checks the stored channel itself. Returns None without writing when the stored
    on-chain state was not verified recently enough to accept against, or when the channel's
    TIP-1166 opening commitment is not known yet (the caller's slower path looks it up).
    """
    signer = authorized_signer(descriptor)

    def signature_valid(opening_commitment: str) -> bool:
        return verify_voucher(
            context.escrow,
            context.chain_id,
            voucher,
            signer,
            configurable=context.configurable_vouchers,
            opening_commitment=opening_commitment,
        )

    cached = context.opening_commitments.get(voucher.channel_id.lower())
    if cached is not None and not signature_valid(cached):
        raise InvalidSignatureError("invalid voucher signature")
    charge_amount = context.charge_amount

    def change(current: ChannelState | None) -> StoreChange[VoucherAcceptance | None]:
        if current is None:
            raise ChannelNotFoundError("channel not found")
        if not is_precompile_state(current) or current.descriptor is None:
            raise VerificationFailedError("channel is not precompile-backed")
        commitment = current.opening_commitment or cached
        if commitment is None:
            return StoreChange("noop", None)
        if commitment != cached and not signature_valid(commitment):
            raise InvalidSignatureError("invalid voucher signature")
        assert_same_descriptor(descriptor, current.descriptor)
        validate_channel_descriptor(
            descriptor,
            voucher.channel_id,
            context.chain_id,
            context.escrow,
            current.payee,
            current.token,
        )
        assert_credential_source_can_spend(
            chain_id=context.chain_id, channel=current, source=context.credential_source
        )
        if current.finalized:
            raise ChannelClosedError("channel is finalized")
        if not _can_use_stored_channel_state(context, current, voucher):
            return StoreChange("noop", None)
        if (
            context.require_voucher_advance
            and voucher.cumulative_amount <= current.highest_voucher_amount
        ):
            raise DeltaTooSmallError("voucher does not add new funds for this request")
        channel_state = _stored_channel_state(current)
        validation = assert_voucher_amounts(
            channel=current,
            channel_state=channel_state,
            min_voucher_delta=context.min_voucher_delta,
            voucher=voucher,
        )
        if validation.already_accepted and charge_amount is None:
            return StoreChange("noop", VoucherAcceptance(current, False))
        acceptance = plan_voucher_acceptance(
            accepted=accept_voucher_state_update(
                channel_state=channel_state, current=current, voucher=voucher
            ),
            charge_amount=charge_amount,
        )
        return StoreChange("set", acceptance, acceptance.channel)

    outcome = await store.update_channel_result(voucher.channel_id, change)
    if outcome is None:
        return None
    if charge_amount is not None:
        if not outcome.charged:
            raise insufficient_balance_for_charge(outcome.channel, charge_amount)
        if context.on_charged is not None:
            context.on_charged(outcome.channel)
    return create_session_receipt(
        challenge_id=context.challenge.id,
        channel_id=voucher.channel_id,
        accepted_cumulative=outcome.channel.highest_voucher_amount,
        spent=outcome.channel.spent,
        units=outcome.channel.units,
    )


@dataclass(frozen=True, slots=True)
class _OnChainRead:
    """An on-chain channel read and when it was issued (Unix ms)."""

    started_at: int
    state: asyncio.Future[OnChainChannelState]


_background_reads: set[asyncio.Future[None]] = set()
"""Background read recordings, held so they are not collected before they finish."""


def _record_on_chain_read_in_background(
    context: CredentialContext, channel_id: str, read: _OnChainRead
) -> None:
    """Record an on-chain read a voucher did not wait for.

    A pending close is persisted so later vouchers are rejected, and open state extends the
    verified age of the stored channel.
    """

    async def record() -> None:
        state = await read.state
        if state.close_requested_at != 0:
            await _record_pending_close(context, channel_id, state)
            return
        if state.deposit == 0:
            # A closed or missing channel: stop trusting the stored state, so the next voucher
            # takes the foreground read and is rejected.
            context.last_on_chain_verified.pop(channel_id, None)

            def forget(current: ChannelState | None) -> ChannelState | None:
                if current is None or current.on_chain_verified_at is None:
                    return current
                return replace(current, on_chain_verified_at=None)

            await context.store.update_channel(channel_id, forget)
            return

        def update(current: ChannelState | None) -> ChannelState | None:
            if current is None or current.finalized or current.close_requested_at != 0:
                return current
            on_chain = merge_active_on_chain_state(current, state)
            return replace(
                current,
                close_requested_at=on_chain.close_requested_at,
                deposit=on_chain.deposit,
                settled_on_chain=on_chain.settled_on_chain,
                on_chain_verified_at=max(read.started_at, current.on_chain_verified_at or 0),
            )

        await context.store.update_channel(channel_id, update)

    async def record_quietly() -> None:
        with contextlib.suppress(Exception):
            await record()

    task = asyncio.ensure_future(record_quietly())
    _background_reads.add(task)
    task.add_done_callback(_background_reads.discard)


_SEND_METHODS = frozenset(
    {"eth_sendRawTransaction", "eth_sendRawTransactionSync", "eth_sendTransaction"}
)


class _SendTracker:
    """An RPC client wrapper recording whether a transaction was handed to the node."""

    def __init__(
        self,
        client: httpx.AsyncClient | None,
    ) -> None:
        self._client = client
        self.attempted = False

    async def post(self, url: str, *, json: Any = None, **kwargs: Any) -> httpx.Response:
        from mpp._proxy import async_client

        content: object = json
        method = cast(dict[str, Any], content).get("method") if isinstance(content, dict) else None
        if method in _SEND_METHODS:
            self.attempted = True
        if self._client is not None:
            return await self._client.post(url, json=cast(Any, content), **kwargs)
        async with async_client(timeout=DEFAULT_TIMEOUT) as client:
            return await client.post(url, json=cast(Any, content), **kwargs)


async def _handle_close(context: CredentialContext, payload: ClosePayload) -> SessionReceipt:
    channel, state, cumulative, capture, channel_id = await _check_close(context, payload)
    assert channel.descriptor is not None
    descriptor = channel.descriptor
    now = int(time.time()) or 1
    pending_close_started_at = now
    marked = False

    def mark(current: ChannelState | None) -> ChannelState | None:
        nonlocal capture, marked
        update = mark_pending_close(
            close_requested_at=pending_close_started_at,
            cumulative_amount=cumulative,
            current=reconcile_expired_pending_close(current=current, now=now, state=state),
            on_chain_deposit=state.deposit,
            on_chain_settled=state.settled,
        )
        if update.state is not None:
            capture = update.capture_amount
            marked = True
        return update.state

    await context.store.update_channel(channel_id, mark)
    # Pin the close transaction's expiry to the marker so an expired marker proves it can
    # no longer land.
    valid_before = now + PENDING_CLOSE_VALIDITY_SECONDS
    tracker = _SendTracker(context.http_client)
    tracked_client = cast("httpx.AsyncClient", tracker)
    try:
        assert_settlement_sender(
            operation="close",
            channel_id=channel_id,
            operator=channel.operator or ZERO_ADDRESS,
            payee=channel.payee,
            sender=context.account.address if context.account is not None else None,
        )
        assert context.account is not None
        close_fee_payer = context.fee_payer
        effectively_sponsored = close_fee_payer is not None and not _same(
            close_fee_payer.address, context.account.address
        )
        before_close_send: Callable[[str], Awaitable[None]] | None = None
        if effectively_sponsored and capture == 0:
            assert close_fee_payer is not None
            close_limit = _open_sponsorship_limit(context)
            budget_store = _sponsorship_budget_store(context, limit=close_limit, action="closes")
            close_sponsor = close_fee_payer.address
            close_policy = get_policy(context.chain_id, context.fee_payer_policy)

            async def reserve_close(transaction_hash: str) -> None:
                await reserve_sponsorship(
                    limit=close_limit,
                    store=budget_store,
                    chain_id=context.chain_id,
                    sponsor=close_sponsor,
                    payer=channel.payer,
                    maximum_fee=close_policy.max_total_fee,
                    transaction_id=f"close:{transaction_hash}",
                    scope=LIFECYCLE_SPONSORSHIP_SCOPE,
                )

            before_close_send = reserve_close
        try:
            tx_hash = await chain.close_on_chain(
                context.rpc_url,
                context.account,
                descriptor,
                cumulative,
                capture,
                payload.signature,
                escrow=context.escrow,
                fee_payer=close_fee_payer,
                fee_payer_policy=context.fee_payer_policy,
                fee_token=context.fee_token,
                candidate_fee_tokens=settlement_fee_tokens(context.chain_id, channel.token),
                valid_before=valid_before,
                client=tracked_client,
                before_sponsor_exposure=before_close_send,
            )
        except SponsorshipExhaustedError:
            tx_hash = await chain.close_on_chain(
                context.rpc_url,
                context.account,
                descriptor,
                cumulative,
                capture,
                payload.signature,
                escrow=context.escrow,
                fee_payer=None,
                fee_payer_policy=context.fee_payer_policy,
                fee_token=context.fee_token,
                candidate_fee_tokens=settlement_fee_tokens(context.chain_id, channel.token),
                valid_before=valid_before,
                client=tracked_client,
                before_sponsor_exposure=None,
            )
        receipt = await chain.wait_for_successful_receipt(
            context.rpc_url, tx_hash, client=context.http_client
        )
    except Exception as error:
        await report_session_settlement_failure(
            context.on_session_settlement_failure,
            SessionSettlementFailureContext(
                chain_id=context.chain_id, channel_id=channel_id, error=error, trigger="close"
            ),
        )
        # A close whose send was attempted may still land, so it keeps the marker until it
        # expires and a later credential reconciles it. Verification errors prove a revert.
        failed = not tracker.attempted or isinstance(error, VerificationFailedError)
        if marked and failed:

            def clear(current: ChannelState | None) -> ChannelState | None:
                if current is not None and current.close_requested_at == pending_close_started_at:
                    return replace(current, close_requested_at=0)
                return current

            await context.store.update_channel(channel_id, clear)
        raise
    closed = chain.get_channel_event(receipt, "ChannelClosed", channel_id)
    settled_to_payee = int(closed["settledToPayee"])
    refunded_to_payer = int(closed["refundedToPayer"])
    if settled_to_payee > capture or settled_to_payee + refunded_to_payer > state.deposit:
        raise VerificationFailedError("ChannelClosed amounts do not match state")
    final_capture = capture
    updated = await context.store.update_channel(
        channel_id,
        lambda current: finalize_closed_channel_state(
            capture_amount=final_capture,
            channel_id=channel_id,
            cumulative_amount=cumulative,
            current=current,
            signature=payload.signature,
        ),
    )
    await emit_session_settlement(
        context.on_session_settlement,
        SessionSettlementContext(
            tx_hash=tx_hash,
            channel_id=channel_id,
            trigger="close",
            amount=settled_to_payee,
            delta=settled_to_payee - state.settled,
        ),
    )
    source = updated or channel
    return create_session_receipt(
        challenge_id=context.challenge.id,
        channel_id=channel_id,
        accepted_cumulative=cumulative,
        spent=source.spent,
        units=source.units,
        tx_hash=tx_hash,
    )
