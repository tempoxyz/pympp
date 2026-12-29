"""Tempo payment intents (server-side verification).

Implements the charge intent for Tempo payments.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import math
import re
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal

from eth_abi.abi import decode
from eth_abi.exceptions import DecodingError
from pydantic import AliasPath, Field, ValidationError

from mpp import Credential, Receipt, _payment_stage
from mpp._defaults import DEFAULT_CONFIRMATION_TIMEOUT, DEFAULT_PAID_RETRY_TIMEOUT, DEFAULT_TIMEOUT
from mpp._did import parse_pkh_source
from mpp._replay_store import require_explicit_store
from mpp._typing import is_dict, is_list
from mpp._validation import Validation
from mpp.errors import (
    CredentialReplayedError,
    InternalPaymentError,
    InvalidChallengeError,
    PaymentExpiredError,
    PaymentSimulationError,
    VerificationError,
    _BroadcastOutcomeUnknownError,
)
from mpp.methods.tempo import _fee_payer, _machine_token, _sponsored_admission
from mpp.methods.tempo import sponsor_budget as _sponsor_budget
from mpp.methods.tempo._defaults import fee_tokens_for_chain, rpc_url_for_chain
from mpp.methods.tempo._fee_token import fee_budget, resolve_fee_token
from mpp.methods.tempo._rpc import (
    RpcError,
    _post,
    _raise_for_status,
    _rpc_call,
    _tip20_balance,
)
from mpp.methods.tempo.fee_payer_policy import MIN_REMAINING_VALIDITY_SECONDS, get_policy
from mpp.methods.tempo.remote_fee_payer import RemoteFeePayer
from mpp.methods.tempo.schemas import (
    MAX_SPLITS,
    ChargeRequest,
    CredentialPayload,
    HashCredentialPayload,
    ProofCredentialPayload,
    Split,
    TransactionCredentialPayload,
    ZoneCredentialPayload,
)
from mpp.replay import (
    TEMPO_CHARGE,
    TEMPO_CHARGE_CLIENT,
    TEMPO_CHARGE_COUNTED,
    TEMPO_CHARGE_ZONE,
    TEMPO_PROOF,
    ReplayLedger,
)
from mpp.store import (
    _NEVER_EXPIRES_MS,
    AtomicStore,
    Change,
    Store,
    _require_atomic,
)

if TYPE_CHECKING:
    import httpx

    from mpp.methods.tempo.account import TempoAccount

logger = logging.getLogger(__name__)


def _challenge_expired(expires: str) -> bool:
    """Return whether a challenge ``expires`` timestamp has been reached."""
    return datetime.fromisoformat(expires.replace("Z", "+00:00")) <= datetime.now(UTC)


def _replay_expires_ms(expires: str | None, grace: float = 0.0) -> float:
    """When a replay claim for a challenge expiring at ``expires`` lapses, in Unix milliseconds.

    ``grace`` seconds after the expiry, as mppx's charge claims. A challenge without an
    expiry keeps its claims for good, as earlier releases kept every claim.
    """
    if expires is None:
        return float(_NEVER_EXPIRES_MS)
    return (datetime.fromisoformat(expires.replace("Z", "+00:00")).timestamp() + grace) * 1000


TRANSFER_SELECTOR = "a9059cbb"
TRANSFER_WITH_MEMO_SELECTOR = "95777d59"
APPROVE_SELECTOR = "095ea7b3"
# swapExactAmountOut(address,address,uint128,uint128)
SWAP_EXACT_AMOUNT_OUT_SELECTOR = "f0122b75"

SELECTOR_HEX_LEN = 8
ABI_WORD_HEX_LEN = 64
TRANSFER_CALL_DATA_HEX_LEN = SELECTOR_HEX_LEN + (2 * ABI_WORD_HEX_LEN)
TRANSFER_WITH_MEMO_CALL_DATA_HEX_LEN = SELECTOR_HEX_LEN + (3 * ABI_WORD_HEX_LEN)
APPROVE_CALL_DATA_HEX_LEN = SELECTOR_HEX_LEN + (2 * ABI_WORD_HEX_LEN)
SWAP_EXACT_AMOUNT_OUT_CALL_DATA_HEX_LEN = SELECTOR_HEX_LEN + (4 * ABI_WORD_HEX_LEN)

TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
TRANSFER_WITH_MEMO_TOPIC = "0x57bc7354aa85aed339e000bccffabbc529466af35f0772c8f8ee1145927de7f0"

ZERO_ADDRESS = "0x0000000000000000000000000000000000000000"

# The ``type`` of the record a charge server keeps of its own broadcast of a transaction for a
# challenge, as mppx writes it.
_OWN_BROADCAST_TYPE = "mppx:broadcast"


class _TransactionReverted(VerificationError):
    """A receipt establishes that the submitted transaction reverted."""

    type = VerificationError.type
    title = VerificationError.title


class _BroadcastReverted(_TransactionReverted):
    """A confirmed receipt shows this attempt's own transaction reverted.

    Its 402 offers a fresh Challenge: the transaction is final, so its Credential must not be
    resent, and the submitted Challenge may have expired while the transaction confirmed.
    """

    type = VerificationError.type
    title = VerificationError.title
    _refresh_challenge: bool = True


def _assert_not_reverted(receipt: Mapping[str, Any], tx_hash: str) -> None:
    """Raise if ``receipt`` shows the broadcast transaction ``tx_hash`` reverted.

    As mppx, the failure names the reverted hash in ``details["revertedTransaction"]``.
    """
    receipt_hash = receipt.get("transactionHash")
    if (
        receipt.get("status") == "0x0"
        and isinstance(receipt_hash, str)
        and receipt_hash.lower() == tx_hash.lower()
    ):
        raise _BroadcastReverted(
            "Payment verification failed: transaction reverted.",
            details={"revertedTransaction": tx_hash},
        )


async def _cancel_and_join(task: asyncio.Future[Any]) -> None:
    """Cancel ``task`` and wait for it to settle, discarding its outcome.

    The wait outlasts further cancellations of the caller, so nothing the caller releases
    afterwards races the task; the caller re-raises its own cancellation.
    """
    task.cancel()
    while not task.done():
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.wait({task})
    if not task.cancelled():
        task.exception()


def _is_reverted_broadcast(error: BaseException) -> bool:
    """Whether ``error`` reports a reverted receipt for the broadcast transaction."""
    return isinstance(error, _TransactionReverted) and bool(
        error.details and "revertedTransaction" in error.details
    )


class _TransactionNotIncluded(VerificationError):
    """Chain time and receipt lookup establish that an expired transaction cannot land."""

    type = VerificationError.type
    title = VerificationError.title


ACCOUNT_KEYCHAIN = "0xaAAAaaAA00000000000000000000000000000000"
# getKey(address account,address keyId) -> (uint8,address,uint64,bool,bool)
GET_KEY_SELECTOR = "bc298553"
STABLECOIN_DEX = "0xdec0000000000000000000000000000000000000"

MAX_TRANSFERS = MAX_SPLITS + 1
# Broadcast errors meaning the node already holds this transaction.
ALREADY_KNOWN_TRANSACTION_RE = re.compile(r"\b(?:already ?known|known transaction)\b", re.I)
# Tempo's answer when the sender-signed transaction was already accepted. Its
# replay key leaves out both signatures, so another envelope of the same
# transaction (re-signed, or co-signed by another fee payer) raises it too.
EXPIRING_NONCE_REPLAY_RE = re.compile(r"\bExpiringNonceReplay\b", re.I)
# EIP-7966: the transaction was pooled but not confirmed within the sync timeout.
SYNC_CONFIRMATION_TIMEOUT_CODE = 4
# Seconds between receipt lookups; matches mppx's default Tempo polling interval.
RECEIPT_POLL_INTERVAL = 0.5
# Seconds past a transaction's ``valid_before`` after which it cannot be included.
VALID_BEFORE_GRACE = 2.0
# Seconds a zero-amount proof claim outlives its challenge's expiry.
_PROOF_CLAIM_GRACE = 300.0


def _assert_not_expired(valid_before: int) -> None:
    """Reject a sponsored transaction whose ``valid_before`` has passed."""
    if valid_before <= int(time.time()):
        raise VerificationError(
            f"Fee payer envelope expired: valid_before ({valid_before}) is not in the future"
        )


def _assert_remaining_validity(valid_before: int) -> None:
    """Reject a sponsored transaction that could expire before it is included."""
    _assert_not_expired(valid_before)
    # Leave time to simulate, broadcast and include the sponsored transaction.
    if valid_before < math.ceil(time.time()) + MIN_REMAINING_VALIDITY_SECONDS:
        raise VerificationError(
            "Invalid transaction: fee-sponsored transaction needs at least "
            f"{MIN_REMAINING_VALIDITY_SECONDS} seconds of remaining validity"
        )


def _transaction_valid_before(raw_tx: str) -> int | None:
    """Return a Tempo transaction's ``valid_before`` timestamp, if it has one."""
    try:
        from mpp.methods.tempo import _rlp as rlp

        tx_bytes = bytes.fromhex(_strip_0x(raw_tx))
        if tx_bytes[:1] not in (b"\x76", b"\x78"):
            return None
        decoded = rlp.decode(tx_bytes[1:])
    except Exception:
        return None
    if not is_list(decoded) or len(decoded) <= 8:
        return None
    valid_before = decoded[8]
    if not isinstance(valid_before, bytes) or not valid_before:
        return None
    return int.from_bytes(valid_before, "big")


def _raw_transaction_hash(raw_tx: str) -> str:
    """Return the transaction hash for a raw signed transaction."""
    from eth_hash.auto import keccak

    try:
        tx_bytes = bytes.fromhex(raw_tx[2:] if raw_tx.startswith("0x") else raw_tx)
    except ValueError as err:
        raise VerificationError("Invalid transaction signature") from err

    return "0x" + keccak(tx_bytes).hex()


def _canonical_signature(signature: bytes) -> bytes:
    """Encode secp256k1 recovery IDs as 27/28, including inside keychain signatures."""
    # Iterative: a client controls the nesting depth of keychain wrappers.
    prefixes: list[bytes] = []
    while (
        not (len(signature) == 65 and signature[64] in (0, 1))
        and len(signature) > 21
        and signature[0] in (0x03, 0x04)
    ):
        prefixes.append(signature[:21])
        signature = signature[21:]
    if len(signature) == 65 and signature[64] in (0, 1):
        signature = signature[:64] + bytes([signature[64] + 27])
    return b"".join(prefixes) + signature


def _canonical_raw_transaction(raw_tx: str) -> str:
    """Return the canonical encoding of a signed 0x76 Tempo transaction.

    Tempo nodes accept raw (0/1) secp256k1 recovery IDs and normalize them to
    27/28 before deriving the transaction hash. Broadcasting and hashing the
    canonical envelope keeps replay keys and receipt hashes equal to the node's.
    Anything that does not decode as a 0x76 transaction is returned unchanged.
    """
    from mpp.methods.tempo import _rlp as rlp

    try:
        tx_bytes = bytes.fromhex(raw_tx.removeprefix("0x"))
        if tx_bytes[:1] != b"\x76":
            return raw_tx
        fields = rlp.decode(tx_bytes[1:])
    except Exception:
        return raw_tx
    if not is_list(fields) or len(fields) not in (14, 15):
        return raw_tx
    signature = fields[-1]
    if not isinstance(signature, bytes):
        return raw_tx
    canonical = _canonical_signature(signature)
    if canonical == signature:
        return raw_tx
    return "0x" + (b"\x76" + rlp.encode([*fields[:-1], canonical])).hex()


def _signed_transaction(raw_tx: str) -> tuple[list[Any], bytes, bytes] | None:
    """Decode a hex signed Tempo transaction, or None when it is not one."""
    try:
        raw = bytes.fromhex(_strip_0x(raw_tx))
    except ValueError:
        return None
    return _decode_signed_transaction(raw)


def _pull_transaction_hash(raw_tx: str) -> str | None:
    """The hash the chain records for an unsponsored signed 0x76 transaction, else None."""
    if _strip_0x(raw_tx)[:2] != "76" or _signed_transaction(raw_tx) is None:
        return None
    return _raw_transaction_hash(_canonical_raw_transaction(raw_tx)).lower()


def _sender_recovered(raw_tx: str) -> bool:
    """Whether a signed transaction's sender signature is a 65-byte secp256k1 signature,
    the one kind recovered before broadcast. Keychain, multisig, P256 and WebAuthn
    signatures name their account, which the chain authenticates at settlement."""
    decoded = _signed_transaction(raw_tx)
    return decoded is not None and len(decoded[1]) == 65


def _decode_signed_transaction(raw: bytes) -> tuple[list[Any], bytes, bytes] | None:
    """Decode a 0x76 or 0x78 Tempo transaction into its fields, sender signature and the hash
    the sender signed, or None when it is malformed.

    The sender signs with an empty fee token and a 0x00 marker when a fee payer co-signs.
    """
    from eth_hash.auto import keccak

    from mpp.methods.tempo import _rlp as rlp

    if raw[:1] not in (b"\x76", b"\x78"):
        return None
    try:
        fields = rlp.decode(raw[1:])
    except Exception:
        return None
    if not is_list(fields) or len(fields) not in (14, 15):
        return None
    signature = fields[-1]
    if not isinstance(signature, bytes) or not signature:
        return None
    sponsored = raw[0] == 0x78 or fields[11] != b""
    preimage = [
        *fields[:10],
        b"" if sponsored else fields[10],
        b"\x00" if sponsored else b"",
        *fields[12:-1],
    ]
    return list(fields), signature, keccak(b"\x76" + rlp.encode(preimage))


def _transaction_sender(raw_tx: str) -> str | None:
    """Return the lowercase address of the account a Tempo transaction debits.

    The sender is derived from the sender signature: secp256k1 signatures are
    recovered over the sender signing hash; keychain, multisig, P256 and
    WebAuthn signatures name the account (keychain root, multisig account, or
    public-key address), which the chain authenticates at settlement. A 0x78
    fee payer envelope must also declare that sender in its sender slot.

    Returns ``None`` if the transaction is malformed or the sender cannot be
    derived.
    """
    from eth_account import Account

    try:
        tx_bytes = bytes.fromhex(raw_tx.removeprefix("0x"))
    except ValueError:
        return None
    decoded = _decode_signed_transaction(tx_bytes)
    if decoded is None:
        return None
    fields, signature, sign_hash = decoded
    is_envelope = tx_bytes[0] == 0x78
    sender_slot = fields[11]

    sender: str | None = None
    if len(signature) == 65:
        try:
            sender = Account._recover_hash(sign_hash, signature=signature)
        except Exception:
            return None
    else:
        sender = _fee_payer.signature_envelope_signer(signature)
    if sender is None:
        return None
    sender = sender.lower()
    if is_envelope and sender_slot != bytes.fromhex(sender[2:]):
        return None
    return sender


def _parse_memo_bytes(memo: str | None) -> bytes | None:
    """Parse a hex memo string into 32 bytes.

    Returns None when no memo is supplied. Raises VerificationError when a memo
    is explicitly provided but cannot be decoded as exactly 32 bytes of hex.
    """
    if memo is None:
        return None
    hex_str = memo[2:] if memo.startswith("0x") else memo
    try:
        b = bytes.fromhex(hex_str)
    except ValueError as err:
        raise VerificationError(f"Invalid memo hex: {memo}") from err
    if len(b) != 32:
        raise VerificationError(f"Memo must be exactly 32 bytes, got {len(b)}")
    return b


@dataclass
class Transfer:
    """A single transfer in a charge (primary or split)."""

    amount: int
    recipient: str
    memo: bytes | None = None


def get_transfers(
    total_amount: int,
    primary_recipient: str,
    primary_memo: str | None,
    splits: list[Split] | None,
) -> list[Transfer]:
    """Compute the ordered list of transfers for a charge.

    The primary transfer receives total_amount - sum(splits) and inherits
    the top-level memo. Split transfers follow in declaration order.
    """
    if not splits:
        return [
            Transfer(
                amount=total_amount,
                recipient=primary_recipient,
                memo=_parse_memo_bytes(primary_memo),
            )
        ]

    if len(splits) > MAX_SPLITS:
        raise VerificationError(f"Too many splits: {len(splits)} (max {MAX_SPLITS})")

    split_sum = 0
    split_transfers: list[Transfer] = []

    for s in splits:
        amt = int(s.amount)
        if amt <= 0:
            raise VerificationError("Split amount must be greater than zero")
        split_sum += amt
        split_transfers.append(
            Transfer(
                amount=amt,
                recipient=s.recipient,
                memo=_parse_memo_bytes(s.memo),
            )
        )

    if split_sum >= total_amount:
        raise VerificationError(
            f"Sum of splits ({split_sum}) must be less than total amount ({total_amount})"
        )

    primary_amount = total_amount - split_sum
    transfers = [
        Transfer(
            amount=primary_amount,
            recipient=primary_recipient,
            memo=_parse_memo_bytes(primary_memo),
        )
    ]
    transfers.extend(split_transfers)
    return transfers


def _is_zone_settlement_transfer(from_address: str) -> bool:
    """Whether a transfer is a Zone portal paying out a Zone withdrawal.

    A settled withdrawal is claimed by its portal and sender tag (a ``zone``
    credential). Matching the same transfer for a ``hash`` or ``transaction``
    credential would let one withdrawal pay twice, since the two credentials reserve
    different replay keys, so transfer matching skips it, whatever the credential's
    source or ``validate_sender`` says. One portal transaction settles many
    withdrawals, so the zone path can't reserve the transaction hash instead (mppx).
    """
    from mpp.methods.tempo._zone import is_portal_address

    return is_portal_address(from_address)


def _match_single_transfer_calldata(
    call_data_hex: str,
    recipient: str,
    amount: int,
    memo: bytes | None,
) -> bool:
    """Check if ABI-encoded calldata matches a single expected transfer."""
    call_data_hex = _strip_0x(call_data_hex)
    if len(call_data_hex) < TRANSFER_CALL_DATA_HEX_LEN:
        return False

    selector = call_data_hex[:SELECTOR_HEX_LEN].lower()

    if memo is not None:
        if selector != TRANSFER_WITH_MEMO_SELECTOR:
            return False
        decoded = _decode_static_call_args(
            call_data_hex,
            ("address", "uint256", "bytes32"),
            TRANSFER_WITH_MEMO_CALL_DATA_HEX_LEN,
        )
    elif selector == TRANSFER_WITH_MEMO_SELECTOR:
        decoded = _decode_static_call_args(
            call_data_hex,
            ("address", "uint256", "bytes32"),
            TRANSFER_WITH_MEMO_CALL_DATA_HEX_LEN,
        )
    elif selector != TRANSFER_SELECTOR:
        return False
    else:
        decoded = _decode_static_call_args(
            call_data_hex,
            ("address", "uint256"),
            TRANSFER_CALL_DATA_HEX_LEN,
        )

    if decoded is None:
        return False

    decoded_to = decoded[0]
    decoded_amount = decoded[1]

    if decoded_to.lower() != recipient.lower():
        return False
    if decoded_amount != amount:
        return False

    if memo is not None:
        decoded_memo = decoded[2]
        if decoded_memo != memo:
            return False

    return True


@dataclass(frozen=True, slots=True)
class MatchedTransferLog:
    kind: Literal["memo", "transfer"]
    memo: str | None = None
    sender: str | None = None
    """Lowercase ``from`` address of the transfer."""


@dataclass(frozen=True, slots=True)
class SenderValidation:
    """Arguments passed to a ``validate_sender`` callback on a sender mismatch."""

    expected_sender: str
    """The expected sender: the address declared in the credential source."""
    sender: str
    """The actual ``from`` address on the transfer log."""
    source: str | None
    """The raw credential source DID, if provided."""


# Authorizes a transfer whose sender differs from the expected sender;
# return ``True`` to accept.
ValidateSender = Callable[[SenderValidation], bool]

# Receives a transaction credential's exact final serialized bytes (``0x``-prefixed hex)
# before they are broadcast; see ``ChargeIntent``'s ``prepare_broadcast``.
PrepareBroadcast = Callable[[str], Awaitable[None]]


def _rpc_error_msg(result: dict[str, Any]) -> str:
    """Extract error message from a JSON-RPC error response."""
    error_obj = result["error"]
    if is_dict(error_obj):
        msg = error_obj.get("message") or error_obj.get("name") or str(error_obj)
        data = error_obj.get("data", "")
        return f"{msg}: {data}" if data else msg
    return str(error_obj)


# JSON-RPC ``execution reverted`` (EIP-1474); other execution errors say "revert".
_EXECUTION_ERROR_CODES = frozenset({3})


class _UnpaddedSponsoredSimulation(dict[str, Any]):
    """A sponsored ``eth_call`` without the full gas buffer: running out of gas alone passes.

    A hosted signature covers the client's gas limit, and a local fee payer's
    padding can be clamped by its sponsor policy, so the request may lack gas
    for the sponsored ``eth_call``'s extra charge; the sender simulation already
    checked the broadcast limit (see ``_fee_payer.sender_simulation_request``).
    """


_SimulationRequest = dict[str, Any] | Callable[[], dict[str, Any]]
"""An ``eth_call`` request, or a callable that builds one once earlier simulations passed."""


_MEMO_NOT_BOUND = "Payment verification failed: memo is not bound to this challenge."
"""A payment's attribution memo is missing, or names another realm or challenge (mppx)."""


def _memo_not_bound(push: bool) -> VerificationError:
    """The error for a payment whose attribution memo doesn't bind it to this challenge.

    A push payment (hash or Zone credential) fails verification, as in mppx. A pull
    payment keeps answering as a replayed credential.
    """
    if push:
        return VerificationError(_MEMO_NOT_BOUND)
    return CredentialReplayedError("memo is not bound to this challenge")


_CHALLENGE_NONCE_KEYS = ("_mpp_nonce", "_mppx_nonce")
"""Opaque keys of the per-issuance nonce: the current one and earlier mppx releases'."""


def _has_challenge_nonce(opaque: str | None) -> bool:
    """Whether a credential's challenge carries a per-issuance nonce in its opaque metadata.

    Reads the base64url opaque value the challenge HMAC covers, like mppx's
    ChallengeMeta.hasNonce. Anything unreadable has no nonce.
    """
    from mpp._parsing import ParseError, _b64_decode

    if opaque is None:
        return False
    try:
        meta: object = _b64_decode(opaque)
    except (ParseError, ValueError, TypeError):
        return False
    if not is_dict(meta):
        return False
    return any(isinstance(meta.get(key), str) for key in _CHALLENGE_NONCE_KEYS)


def _is_ambiguous_broadcast_error(
    error: Exception | dict[str, Any], *, resubmitted: bool = False
) -> bool:
    """Return true when a failed broadcast may have reached the mempool.

    ``error`` is the exception raised by the send, matched anywhere in its
    ``__cause__``/``__context__`` chain, or the JSON-RPC error response.
    Ambiguous outcomes, worth polling for a receipt:

    - Timeouts (including the local confirmation deadline) and lost
      connections after the request was sent. Connect and pool failures mean
      it was never sent.
    - HTTP 5xx responses. Other statuses are definitive.
    - JSON-RPC code 4, the EIP-7966 timeout for a pooled, unconfirmed transaction.
    - Messages matching "already known" or "known transaction": already pooled.
    - Tempo's ``ExpiringNonceReplay``, only when ``resubmitted``: this server
      already broadcast this exact envelope (a reconciled retry), so it may be
      pooled. Otherwise the error only says some envelope of the same
      sender-signed transaction was accepted, possibly with another hash that
      polling this one would never find, so it is definitive (one lookup).

    Everything else (e.g. -32601, -32602, insufficient funds) is definitive.
    """
    import httpx

    if isinstance(error, dict):
        rpc_error = error.get("error")
        if is_dict(rpc_error) and rpc_error.get("code") == SYNC_CONFIRMATION_TIMEOUT_CODE:
            return True
        message = _rpc_error_msg(error)
        if EXPIRING_NONCE_REPLAY_RE.search(message):
            return resubmitted
        return ALREADY_KNOWN_TRANSACTION_RE.search(message) is not None

    seen: set[int] = set()
    cause: BaseException | None = error
    while cause is not None and id(cause) not in seen:
        seen.add(id(cause))
        if isinstance(cause, (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)):
            return False
        if isinstance(cause, httpx.HTTPStatusError):
            return cause.response.status_code >= 500
        if isinstance(
            cause,
            (TimeoutError, httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError),
        ):
            return True
        if EXPIRING_NONCE_REPLAY_RE.search(str(cause)):
            return resubmitted
        if ALREADY_KNOWN_TRANSACTION_RE.search(str(cause)):
            return True
        cause = cause.__cause__ or cause.__context__
    return False


def _is_duplicate_broadcast_error(error: Exception | dict[str, Any]) -> bool:
    """Whether a failed broadcast says the node already holds the transaction ("already known",
    "known transaction" or Tempo's ``ExpiringNonceReplay``), as mppx's
    ``isDuplicateBroadcastError``.

    ``error`` is the exception raised by the send, matched anywhere in its
    ``__cause__``/``__context__`` chain, or the JSON-RPC error response.
    """

    def duplicate(message: str) -> bool:
        return bool(
            ALREADY_KNOWN_TRANSACTION_RE.search(message) or EXPIRING_NONCE_REPLAY_RE.search(message)
        )

    if isinstance(error, dict):
        return duplicate(_rpc_error_msg(error))
    seen: set[int] = set()
    cause: BaseException | None = error
    while cause is not None and id(cause) not in seen:
        seen.add(id(cause))
        if duplicate(str(cause)):
            return True
        cause = cause.__cause__ or cause.__context__
    return False


def _strip_0x(hex_str: str) -> str:
    return hex_str[2:] if hex_str.startswith(("0x", "0X")) else hex_str


def _is_true(word: bytes | None) -> bool:
    """Whether an ABI ``bool`` return value is ``true``."""
    return word is not None and len(word) == 32 and int.from_bytes(word, "big") == 1


def _is_false(word: bytes) -> bool:
    """Whether an ABI ``bool`` return value is ``false``."""
    return len(word) == 32 and int.from_bytes(word, "big") == 0


async def _false_word() -> bytes:
    """An ABI ``false``, for a read that need not be made."""
    return bytes(32)


def _decode_static_call_args(
    call_data_hex: str,
    arg_types: tuple[str, ...],
    expected_hex_len: int,
) -> tuple[Any, ...] | None:
    call_data_hex = _strip_0x(call_data_hex)
    if len(call_data_hex) != expected_hex_len:
        return None

    try:
        args_bytes = bytes.fromhex(call_data_hex[SELECTOR_HEX_LEN:])
        return decode(arg_types, args_bytes, strict=True)
    except (ValueError, DecodingError):
        return None


def _validate_call_scope(calls: list[tuple[str, int, str]]) -> int:
    if not calls:
        raise VerificationError("Transaction contains no calls")

    selectors = [call_data[:8].lower() for _, _, call_data in calls]
    has_swap_prefix = selectors[0] == APPROVE_SELECTOR

    if has_swap_prefix:
        if len(selectors) < 3 or selectors[1] != SWAP_EXACT_AMOUNT_OUT_SELECTOR:
            raise VerificationError("Invalid transaction: disallowed call pattern")
        transfer_selectors = selectors[2:]
    else:
        if selectors[0] == SWAP_EXACT_AMOUNT_OUT_SELECTOR:
            raise VerificationError("Invalid transaction: disallowed call pattern")
        transfer_selectors = selectors

    if (
        not transfer_selectors
        or len(transfer_selectors) > MAX_TRANSFERS
        or any(
            selector not in (TRANSFER_SELECTOR, TRANSFER_WITH_MEMO_SELECTOR)
            for selector in transfer_selectors
        )
    ):
        raise VerificationError("Invalid transaction: disallowed call pattern")

    if has_swap_prefix:
        approve_to, approve_value, approve_data = calls[0]
        swap_to, swap_value, swap_data = calls[1]
        # Like mppx, no call may carry a native value.
        if approve_value or swap_value:
            raise VerificationError("Invalid transaction: call value is not allowed")
        decoded_approve = _decode_static_call_args(
            approve_data,
            ("address", "uint256"),
            APPROVE_CALL_DATA_HEX_LEN,
        )
        if decoded_approve is None:
            raise VerificationError("Invalid transaction: malformed approve call data")
        decoded_swap = _decode_static_call_args(
            swap_data,
            ("address", "address", "uint128", "uint128"),
            SWAP_EXACT_AMOUNT_OUT_CALL_DATA_HEX_LEN,
        )
        if decoded_swap is None:
            raise VerificationError("Invalid transaction: malformed swap call data")
        approve_spender = decoded_approve[0]
        swap_token_in = decoded_swap[0]

        if approve_to.lower() != swap_token_in.lower():
            raise VerificationError("Invalid transaction: approve target does not match swap token")
        if approve_spender.lower() != STABLECOIN_DEX.lower():
            raise VerificationError(
                "Invalid transaction: approve spender is not the stablecoin DEX"
            )
        if swap_to.lower() != STABLECOIN_DEX.lower():
            raise VerificationError("Invalid transaction: swap target is not the stablecoin DEX")

    return 2 if has_swap_prefix else 0


def _funding_currency(raw_tx: str, request: ChargeRequest) -> str | None:
    """Return the token a validated pull-mode transaction debits to fund the payment.

    A DEX auto-swap route (approve, swap, transfers) is funded by the approved
    swap input token; a direct transfer route by the charge currency. Call
    validation has already bound the route to the expected transfers.
    """
    from mpp.methods.tempo import _rlp as rlp

    try:
        tx_bytes = bytes.fromhex(raw_tx.removeprefix("0x"))
        first_call = rlp.decode(tx_bytes[1:])[4][0]
        call_to, call_data = first_call[0], first_call[2]
    except Exception:
        return None
    if not isinstance(call_to, bytes) or not isinstance(call_data, bytes):
        return None
    if call_data[:4].hex() == APPROVE_SELECTOR:
        return "0x" + call_to.hex()
    return request.currency


def _rpc_transaction_calls(transaction: dict[str, Any]) -> list[tuple[str, int, str]] | None:
    """Normalize an RPC transaction's calls, or ``None`` if they are malformed.

    Tempo transactions list their batched ``calls``; any other transaction is
    treated as its single ``to``/``input`` call.
    """
    raw_calls = transaction.get("calls")
    if raw_calls is None:
        to = transaction.get("to")
        raw_calls = (
            [{"to": to, "value": transaction.get("value"), "input": transaction.get("input")}]
            if to
            else []
        )
    if not is_list(raw_calls):
        return None
    calls: list[tuple[str, int, str]] = []
    for call in raw_calls:
        if not is_dict(call):
            return None
        to = call.get("to")
        data = call.get("input", call.get("data"))
        value = call.get("value") or "0x0"
        if not isinstance(to, str) or not isinstance(data, str):
            return None
        try:
            value_int = int(value, 16) if isinstance(value, str) else int(value)
        except (TypeError, ValueError):
            return None
        calls.append((to.lower(), value_int, _strip_0x(data)))
    return calls


def _calls_funding_currency(
    calls: list[tuple[str, int, str]], request: ChargeRequest
) -> str | None:
    """Return the token a recognized payment route debits, or ``None``.

    Unrecognized calls leave the funding currency unknown; they do not
    invalidate a payment already verified from its receipt logs.
    """
    try:
        _validate_normalized_calls(calls, request)
    except Exception:
        return None
    if calls[0][2][:8].lower() == APPROVE_SELECTOR:
        return calls[0][0]
    return request.currency


class _VerificationRequest(ChargeRequest):
    """Keep the primary memo for verification without changing the public request schema."""

    primary_memo: object = Field(
        default=None, validation_alias=AliasPath("methodDetails", "memo"), exclude=True
    )


def _primary_memo(request: ChargeRequest) -> str | None:
    if not isinstance(request, _VerificationRequest) or request.primary_memo is None:
        return None
    # Proofs have no transfer. Only parse the memo when matching a payment.
    if not isinstance(request.primary_memo, str):
        raise VerificationError("Invalid primary memo")
    return "0x" + _strip_0x(request.primary_memo).lower()


def _match_machine_token_route(
    calls: list[tuple[str, int, str]], request: ChargeRequest
) -> _machine_token.Route | None:
    """Return the exact machine-token route ``calls`` pay, when the charge enables one."""
    details = request.methodDetails
    if not details.machineTokenEnabled or details.splits:
        return None
    try:
        amount = int(request.amount)
    except ValueError:
        return None
    return _machine_token.match_route(
        calls,
        chain_id=details.chainId,
        currency=request.currency,
        amount=amount,
        recipient=request.recipient,
        memo=_primary_memo(request),
    )


def _has_server_memo(request: Mapping[str, Any], credential: Credential) -> bool:
    """Return whether the route's request or the Challenge's sets ``methodDetails.memo``.

    The request the Challenge signed can differ from the route's current one.
    """
    from mpp._parsing import ParseError, _b64_decode

    requests: list[Mapping[str, Any]] = [request]
    try:
        requests.append(_b64_decode(credential.challenge.request))
    except ParseError:
        pass
    for candidate in requests:
        details = candidate.get("methodDetails")
        if is_dict(details) and details.get("memo") is not None:
            return True
    return False


def _settlement_senders(request: ChargeRequest) -> tuple[str, ...]:
    """Contracts trusted to send a charge's transfer on behalf of the transaction sender."""
    if not request.methodDetails.machineTokenEnabled:
        return ()
    sender = _machine_token.settlement_sender(request.methodDetails.chainId)
    return () if sender is None else (sender.lower(),)


def _validate_normalized_calls(
    calls: list[tuple[str, int, str]], request: ChargeRequest
) -> list[MatchedTransferLog]:
    """Validate calls against the expected transfers and return the payment legs."""
    machine_route = _match_machine_token_route(calls, request)
    if machine_route is not None:
        return [MatchedTransferLog(kind="memo", memo=machine_route.memo)]
    prefix_len = _validate_call_scope(calls)
    if prefix_len == 2:
        approve = _decode_static_call_args(
            calls[0][2], ("address", "uint256"), APPROVE_CALL_DATA_HEX_LEN
        )
        swap = _decode_static_call_args(
            calls[1][2],
            ("address", "address", "uint128", "uint128"),
            SWAP_EXACT_AMOUNT_OUT_CALL_DATA_HEX_LEN,
        )
        # Call scope validation has already checked the canonical encoding.
        assert approve is not None and swap is not None
        token_in, token_out, amount_out, max_amount_in = swap
        if token_out.lower() != request.currency.lower():
            raise VerificationError(
                "Invalid transaction: swap output token does not match currency"
            )
        if token_in.lower() == token_out.lower():
            raise VerificationError("Invalid transaction: swap input and output tokens must differ")
        if not 0 < amount_out <= int(request.amount):
            raise VerificationError(
                "Invalid transaction: swap output must be positive and not exceed payment"
            )
        if max_amount_in <= 0 or approve[1] != max_amount_in:
            raise VerificationError(
                "Invalid transaction: approval must match positive swap maximum input"
            )
    payment_calls = calls[prefix_len:]

    expected = get_transfers(
        int(request.amount),
        request.recipient,
        _primary_memo(request),
        request.methodDetails.splits,
    )

    if len(payment_calls) != len(expected):
        raise VerificationError("Invalid transaction: contains unauthorized extra calls")

    sorted_expected = sorted(expected, key=lambda t: 0 if t.memo else 1)
    used_calls: set[int] = set()
    legs: list[MatchedTransferLog] = []

    for transfer in sorted_expected:
        found = False
        for call_idx, (call_to, call_value, call_data) in enumerate(payment_calls):
            if call_idx in used_calls:
                continue
            if call_to.lower() != request.currency.lower():
                continue
            if call_value:
                continue
            if _match_single_transfer_calldata(
                call_data, transfer.recipient, transfer.amount, transfer.memo
            ):
                used_calls.add(call_idx)
                legs.append(_payment_call_leg(call_data))
                found = True
                break
        if not found:
            raise VerificationError("Invalid transaction: no matching payment call found")

    if len(used_calls) != len(payment_calls):
        raise VerificationError("Invalid transaction: contains unauthorized extra calls")
    return legs


def _transfer_payer(
    from_address: str, receipt: dict[str, Any], settlement_senders: tuple[str, ...]
) -> str:
    """The account a transfer debits: the transaction sender funds a settlement contract's."""
    receipt_from = receipt.get("from")
    if from_address.lower() in settlement_senders and isinstance(receipt_from, str):
        return receipt_from.lower()
    return from_address.lower()


def _payment_call_leg(call_data_hex: str) -> MatchedTransferLog:
    """Describe a validated payment call as a transfer leg for memo binding checks."""
    call_data_hex = _strip_0x(call_data_hex)
    if call_data_hex[:SELECTOR_HEX_LEN].lower() == TRANSFER_WITH_MEMO_SELECTOR:
        decoded = _decode_static_call_args(
            call_data_hex,
            ("address", "uint256", "bytes32"),
            TRANSFER_WITH_MEMO_CALL_DATA_HEX_LEN,
        )
        if decoded is not None:
            return MatchedTransferLog(kind="memo", memo="0x" + decoded[2].hex())
    return MatchedTransferLog(kind="transfer")


# ──────────────────────────────────────────────────────────────────
# Charge intent
# ──────────────────────────────────────────────────────────────────


class ChargeIntent:
    """Tempo charge intent for one-time payments.

    Verifies that a payment transaction matches the requested parameters.

    :func:`mpp.methods.tempo.server.charge` creates and configures one for its
    server methods. You can also create one directly to verify credentials.

    This class manages an HTTP client lifecycle. Use as an async context manager
    for automatic cleanup, or call `aclose()` explicitly when done.

    Replay protection needs a store: pass `store=` (or `Mpp(store=...)`); without one, settling
    a Credential raises. `mpp.stores.MemoryStore()` accepts replay protection scoped to this
    process.

    Example:
        from mpp.methods.tempo import ChargeIntent

        # chain_id resolves RPC automatically
        intent = ChargeIntent(chain_id=42431)

        # Or explicit rpc_url (overrides chain_id)
        intent = ChargeIntent(rpc_url="https://my-rpc.example.com")
    """

    name = "charge"
    _requires_store = True

    def __init__(
        self,
        chain_id: int | None = None,
        rpc_url: str | None = None,
        http_client: httpx.AsyncClient | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        store: Store | None = None,
        validate_sender: ValidateSender | None = None,
        confirmation_timeout: float = DEFAULT_CONFIRMATION_TIMEOUT,
        fee_payer: TempoAccount | RemoteFeePayer | Mapping[str, Any] | str | None = None,
        fee_token: str | None = None,
        allowed_fee_tokens: Sequence[str] | None = None,
        sponsor_budget: _sponsor_budget.SponsorBudget | Literal[False] | None = None,
        credential_grace: float | None = None,
        prepare_broadcast: PrepareBroadcast | None = None,
    ) -> None:
        """Initialize the charge intent.

        Args:
            chain_id: Tempo chain ID (4217 for mainnet, 42431 for
                testnet). Resolves the RPC URL automatically.
            rpc_url: Tempo RPC endpoint URL. Overrides ``chain_id``.
                One of them is required to verify credentials.
            http_client: Optional httpx client for making RPC calls.
                If provided, the caller is responsible for closing it.
            timeout: Request timeout in seconds (default: 30).
            store: Key-value store for tx hash replay protection; zero-amount proof
                credentials are also claimed in it, once per challenge, until the
                challenge expires. Required:
                without one (or ``Mpp(store=...)``), settling a Credential raises. Pass
                ``MemoryStore()`` to accept replay protection scoped to this process; a capped
                one fails new payments at capacity without evicting used hashes. Use a shared
                persistent store across server replicas and restarts.
            validate_sender: Optional callback invoked when a hash-credential
                transfer's sender differs from the expected sender; return
                ``True`` to accept (e.g. smart-account / relayer flows).
            confirmation_timeout: Seconds to wait for a broadcast transaction's
                receipt (default: 30), shared by the synchronous send (at most
                two thirds of it) and, when its outcome is unknown (e.g. a read
                timeout or "already known"), polling for the receipt. Polling
                also stops once the transaction's ``valid_before`` has passed.
                Equivalent to mppx's ``confirmationTimeoutMs``.
            fee_payer: Sponsors (``feePayer``) transactions: an account that
                co-signs them, or a hosted fee-payer service (a
                :class:`~mpp.methods.tempo.remote_fee_payer.RemoteFeePayer`, its
                URL, or a ``{"url", "headers"}`` mapping) asked to co-sign them
                with ``eth_fillTransaction``. Either way the server simulates and
                broadcasts them.
            fee_token: Token a local ``fee_payer`` pays gas in; it must be allowed.
            allowed_fee_tokens: Tokens a sponsored charge may pay gas in.
                Defaults to :func:`fee_tokens_for_chain` for a local fee payer;
                restricts a hosted fee payer's token choice when set.
            sponsor_budget: Caps the fees ``fee_payer`` has in flight (default:
                :class:`~mpp.methods.tempo.sponsor_budget.SponsorBudget` on the
                replay store). Pass ``False`` only when it is enforced elsewhere.
            credential_grace: Seconds after its challenge expires that a ``hash`` or
                ``zone`` credential is still accepted (default: 0, at most 300), when its
                transaction or withdrawal settled on Tempo before the expiry: a client whose
                payment settled late can still redeem it instead of paying again. No other
                credential gets a grace. Equivalent to mppx's ``credentialGraceMs``.
            prepare_broadcast: Async callback that receives a ``transaction`` credential's
                exact final bytes (``0x``-prefixed hex: the co-signed envelope when
                sponsored, the client's signed transaction otherwise) before they are
                broadcast, for example to persist a broadcast fence. It runs beside the final
                pre-broadcast simulation and must not broadcast; the broadcast waits for it,
                and if it raises, the payment fails and nothing is broadcast. Equivalent to
                mppx's ``prepareBroadcast``.

        Raises:
            ValueError: If ``credential_grace`` is not a finite number of seconds
                from 0 to 300.
        """
        from mpp.methods.tempo._zone import REDEMPTION_GRACE

        if credential_grace is None:
            credential_grace = 0.0
        if (
            isinstance(credential_grace, bool)
            or not isinstance(credential_grace, (int, float))
            or not math.isfinite(credential_grace)
            or not 0 <= credential_grace <= REDEMPTION_GRACE
        ):
            raise ValueError(
                "credential_grace must be a finite number of seconds "
                f"from 0 to {REDEMPTION_GRACE:g}."
            )
        self._grace_seconds = float(credential_grace)
        if sponsor_budget is not None and sponsor_budget is not False:
            if not isinstance(sponsor_budget, _sponsor_budget.SponsorBudget):
                raise TypeError("sponsor_budget must be a SponsorBudget, False or None")
        local_fee_payer, remote_fee_payer = _fee_payer.resolve_fee_payer(fee_payer)
        if fee_token is not None and remote_fee_payer is not None:
            raise ValueError("fee_token can only be configured for a local fee_payer")
        if rpc_url is None and chain_id is not None:
            rpc_url = rpc_url_for_chain(chain_id)
        self.rpc_url = rpc_url
        self.fee_payer = local_fee_payer
        self.remote_fee_payer = remote_fee_payer
        self.fee_token = fee_token
        self.allowed_fee_tokens = None if allowed_fee_tokens is None else tuple(allowed_fee_tokens)
        self._http_client = http_client
        self._owns_client = http_client is None
        self._timeout = timeout
        self._store = store
        self._ledger_cache: ReplayLedger | None = None
        self._validate_sender = validate_sender
        self._confirmation_timeout = confirmation_timeout
        self._sponsor_budget = (
            None if sponsor_budget is False else sponsor_budget or _sponsor_budget.SponsorBudget()
        )
        self._sponsor_budget_shared = True
        self._prepare_broadcast = prepare_broadcast

    def _credential_grace(self, credential: Credential) -> float:
        """Seconds past its challenge's expiry this intent accepts ``credential``.

        Only a ``hash`` or ``zone`` credential gets ``credential_grace``: its block proves
        the payment completed before the expiry (:meth:`_assert_settled_before`). And only
        for a challenge issued with the grace on, which carries the expiry grace marker in its
        HMAC-bound opaque metadata: one issued without it (with no grace, or by an earlier
        release, whose replay claims end at the expiry) gets none. A ``hash`` credential gets
        none for a challenge whose marker an earlier release issued either (mppx).
        """
        from mpp._credential_expiry import has_expiry_grace, has_hash_expiry_grace

        payload = credential.payload
        if self._grace_seconds <= 0 or not is_dict(payload):
            return 0.0
        kind = payload.get("type")
        if kind == "zone" and has_expiry_grace(credential.challenge):
            return self._grace_seconds
        if kind == "hash" and has_hash_expiry_grace(credential.challenge):
            return self._grace_seconds
        return 0.0

    @property
    def _issue_expiry_grace(self) -> bool:
        """Whether challenges issued for this intent carry the expiry grace marker."""
        return self._grace_seconds > 0

    def _challenge_expired(self, credential: Credential, expires: str) -> bool:
        """Whether a challenge expired, past any grace its credential gets."""
        grace = self._credential_grace(credential)
        if not grace:
            return _challenge_expired(expires)
        expires_at = datetime.fromisoformat(expires.replace("Z", "+00:00"))
        return datetime.now(UTC) >= expires_at + timedelta(seconds=grace)

    async def __aenter__(self) -> ChargeIntent:
        """Enter async context, creating HTTP client if needed."""
        await self._get_client()
        return self

    async def __aexit__(self, *args: Any) -> None:
        """Exit async context, closing owned HTTP client."""
        await self.aclose()

    async def aclose(self) -> None:
        """Close the HTTP client if we own it."""
        if self._owns_client and self._http_client is not None:
            await self._http_client.aclose()
            self._http_client = None

    def _get_rpc_url(self) -> str:
        """Return the RPC URL, raising if not configured."""
        if self.rpc_url is None:
            raise InternalPaymentError() from RuntimeError("No rpc_url configured on ChargeIntent")
        return self.rpc_url

    async def _get_client(self) -> httpx.AsyncClient:
        """Get or create an HTTP client."""
        if self._http_client is None:
            from mpp._proxy import async_client

            self._http_client = async_client(timeout=self._timeout)
        return self._http_client

    async def _assert_rpc_chain_id(self, expected: int) -> None:
        """Check the settlement RPC against the authenticated charge request."""
        rpc_url = self._get_rpc_url()
        try:
            actual_hex = await _rpc_call(
                rpc_url, "eth_chainId", [], client=await self._get_client()
            )
            actual = int(actual_hex, 16)
        except Exception as error:
            raise InternalPaymentError() from error
        if actual != expected:
            raise InternalPaymentError() from RuntimeError(
                f"RPC chain ID {actual} does not match charge chain ID {expected}"
            )

    def _prepare_credential(
        self,
        credential: Credential,
        request: dict[str, Any],
    ) -> tuple[ChargeRequest, CredentialPayload]:
        """Parse the charge request and credential payload."""
        req = _VerificationRequest.model_validate(request)

        # Expiry is conveyed via the challenge-level expires auth-param,
        # not inside the request body.  Fail closed: reject if missing.
        challenge_expires = credential.challenge.expires
        if not challenge_expires:
            raise VerificationError("Request has expired (no expires)")
        if self._challenge_expired(credential, challenge_expires):
            raise VerificationError("Request has expired")

        payload_data = credential.payload
        if not isinstance(payload_data, dict) or "type" not in payload_data:
            raise VerificationError("Invalid credential payload")

        payload: CredentialPayload
        if payload_data["type"] == "hash":
            payload = HashCredentialPayload.model_validate(payload_data)
        elif payload_data["type"] == "transaction":
            payload = TransactionCredentialPayload.model_validate(payload_data)
        elif payload_data["type"] == "proof":
            payload = ProofCredentialPayload.model_validate(payload_data)
        elif payload_data["type"] == "zone":
            # As mppx: a malformed zone payload (such as an invalid Zone ID) fails
            # verification rather than surfacing a schema error.
            try:
                payload = ZoneCredentialPayload.model_validate(payload_data)
            except ValidationError as exc:
                raise VerificationError("Invalid zone credential payload") from exc
        else:
            raise VerificationError(f"Invalid credential type: {payload_data['type']}")

        # As mppx tempo/server/Charge.ts: zero-amount charges are paid only with
        # proofs, and supportedModes limits hash and zone (push) and transaction (pull)
        # payloads.
        try:
            is_zero_amount = int(req.amount) == 0
        except ValueError:
            raise VerificationError("Invalid charge amount") from None
        is_proof = isinstance(payload, ProofCredentialPayload)
        if is_zero_amount and not is_proof:
            raise VerificationError("Zero-amount challenges require a proof credential.")
        if is_proof and not is_zero_amount:
            raise VerificationError("Proof credentials are only valid for zero-amount challenges.")
        splits = req.methodDetails.splits
        # As mppx's charge request schema: one to ten splits (req-tempo-charge-010/042).
        if splits is not None and not 1 <= len(splits) <= MAX_SPLITS:
            raise VerificationError("Invalid splits")
        # A sponsored charge is paid by pull: the fee payer co-signs a transaction, which a
        # pushed hash never offers (req-tempo-charge-031).
        if isinstance(payload, HashCredentialPayload) and req.methodDetails.feePayer:
            raise VerificationError(
                "Hash credentials are not supported for a sponsored (feePayer) challenge."
            )
        if is_proof and req.methodDetails.splits:
            # mppx never issues these (splits must total less than the amount); a
            # proof pays no one, so it can't satisfy the splits either.
            raise VerificationError("Invalid splits")
        modes = req.methodDetails.supportedModes
        if modes is not None:
            if isinstance(payload, HashCredentialPayload) and "push" not in modes:
                raise VerificationError("Hash credentials are not supported for this challenge.")
            if isinstance(payload, ZoneCredentialPayload) and "push" not in modes:
                raise VerificationError("Zone credentials are not supported for this challenge.")
            if isinstance(payload, TransactionCredentialPayload) and "pull" not in modes:
                raise VerificationError(
                    "Transaction credentials are not supported for this challenge."
                )
        # A server memo is shared by every payer of a route, so it can't bind a pushed
        # transfer to the client that claims it (mppx), whatever supportedModes says.
        if isinstance(payload, HashCredentialPayload) and _has_server_memo(request, credential):
            raise VerificationError(
                "Hash credentials are not supported for a challenge with a memo."
            )
        # A Zone withdrawal carries the challenge-bound attribution memo, so it can't
        # carry the server memo either.
        if isinstance(payload, ZoneCredentialPayload) and _has_server_memo(request, credential):
            raise VerificationError(
                "Zone credentials are not supported for a challenge with a memo."
            )
        # A Zone withdrawal's sender is encrypted, so nothing binds a claimed payer
        # identity to it: refuse one rather than pass it on unverified.
        if isinstance(payload, ZoneCredentialPayload) and credential.source:
            raise VerificationError("Zone credentials must not include a source.")
        # Push (hash, Zone) and proof credentials are bound only to the challenge ID. Without
        # a per-issuance nonce, every requester of the route holds that ID and could redeem
        # someone else's payment, so only pull (transaction) credentials are accepted (mppx).
        if not isinstance(payload, TransactionCredentialPayload) and not _has_challenge_nonce(
            credential.challenge.opaque
        ):
            raise InvalidChallengeError(
                credential.challenge.id,
                f"{payload_data['type']} credentials need a challenge with a nonce",
            )

        return req, payload

    async def validate(
        self,
        credential: Credential,
        request: dict[str, Any],
    ) -> Validation:
        """Validate a charge credential without consuming or broadcasting it.

        Push-mode credentials, including settled Zone withdrawals, are
        verified against the chain without consuming their replay key;
        pull-mode transactions
        are decoded and checked against the request without being broadcast;
        zero-amount proofs are checked against their source without being
        claimed.

        Args:
            credential: The payment credential from the client.
            request: The original payment request parameters.

        Returns:
            A validation record whose ``payer`` is the lowercase address of
            the paying account (the transaction sender in pull mode; the
            sender of the matched transfers in push mode, or ``None`` if they
            differ) and whose ``details`` carry the settlement ``mode`` and,
            in pull mode, the serialized transaction.

            ``details`` also carries:

            - ``payer_verified``: whether ``payer`` is authenticated already, by
              a recovered secp256k1 sender signature, a zero-amount proof or a
              confirmed transfer. ``False`` for a pull-mode transaction signed
              with a keychain, multisig, P256 or WebAuthn key: it only names its
              account, which the chain authenticates at broadcast.
            - ``transaction_hash`` (push and pull): the hash the chain records,
              the same in both modes, so one transfer has one key. ``None`` for a
              pull-mode transaction a fee payer co-signs, whose final hash is
              known only once it is broadcast, and for a ``zone`` credential: one
              portal settlement transaction settles many withdrawals, so its hash
              is not a per-payment key (the receipt's ``reference`` still names it).
            - ``valid_before`` (pull): the transaction's ``valid_before``
              Unix timestamp, or ``None`` when it has none.

        Raises:
            VerificationError: If the credential is invalid.
            InternalPaymentError: If the credential cannot be checked, e.g.
                the RPC node is unreachable or misconfigured.
        """
        req, payload = self._prepare_credential(credential, request)

        if isinstance(payload, ProofCredentialPayload):
            await self._ensure_proof_unused(credential.challenge.id)
            return Validation(
                credential=credential,
                details={"mode": "proof", "payer_verified": True},
                intent=self.name,
                request=dict(request),
                payer=await self._validate_proof(credential, payload, req),
            )

        if isinstance(payload, ZoneCredentialPayload):
            await self._ensure_zone_withdrawal_unused(payload)
            await self._validate_zone(
                payload,
                req,
                challenge_id=credential.challenge.id,
                realm=credential.challenge.realm,
                expires=credential.challenge.expires,
            )
            return Validation(
                credential=credential,
                # The payer is encrypted on the Zone, so it is neither named nor verified.
                details={"mode": "push", "payer_verified": False, "transaction_hash": None},
                intent=self.name,
                request=dict(request),
                payer=None,
            )

        if isinstance(payload, HashCredentialPayload):
            await self._ensure_hash_unused(payload.hash, credential.challenge.id)
            receipt = await self._validate_hash(
                payload,
                req,
                challenge_id=credential.challenge.id,
                realm=credential.challenge.realm,
                source=credential.source,
                expires=credential.challenge.expires,
            )
            payer = receipt.payer
            details: dict[str, Any] = {
                "mode": "push",
                "payer_verified": payer is not None,
                "transaction_hash": payload.hash.lower(),
            }
        else:
            legs = self._validate_transaction_payload(payload.signature, req, strict=True)
            if legs is not None:
                self._assert_challenge_bound_memo(
                    legs,
                    challenge_id=credential.challenge.id,
                    realm=credential.challenge.realm,
                    required=self._requires_bound_memo(req, credential.challenge.digest),
                )
            payer = self._transaction_payer(
                payload.signature, credential.source, req.methodDetails.chainId
            )
            details = {
                "mode": "pull",
                "payer_verified": payer is not None and _sender_recovered(payload.signature),
                "serialized_transaction": payload.signature,
                "transaction_hash": _pull_transaction_hash(payload.signature),
                "valid_before": _transaction_valid_before(payload.signature),
            }

        return Validation(
            credential=credential,
            details=details,
            intent=self.name,
            request=dict(request),
            payer=payer,
        )

    async def broadcast(
        self,
        credential: Credential,
        request: dict[str, Any],
    ) -> Receipt:
        """Perform the terminal charge operation.

        Push-mode credentials reserve the transaction hash's replay key
        before re-verification — so concurrent duplicates fail fast — and
        release it again if verification fails. Pull-mode transactions are
        broadcast to the network. Zero-amount proofs are verified and, when a
        store is configured, claimed once per challenge.

        Args:
            credential: The payment credential from the client.
            request: The original payment request parameters.

        Returns:
            A receipt for the settled payment.

        Raises:
            VerificationError: If the credential is invalid
                (:class:`~mpp.errors.CredentialReplayedError` when the
                transaction hash is already claimed or its transfer is bound
                to another challenge).
            InternalPaymentError: If settlement cannot be confirmed, including
                any other failure after the transaction was broadcast. A server answers a
                broadcast whose outcome is unknown (no receipt appeared) with
                :class:`~mpp.errors.PaymentOutcomeUnknownError`.
        """
        # Mpp can still inject its configured store before the first Credential arrives.
        if self._store is None:
            require_explicit_store("tempo.charge", "tempo.charge(store=...) or Mpp(store=...)")

        req, payload = self._prepare_credential(credential, request)

        if isinstance(payload, ProofCredentialPayload):
            payer = await self._validate_proof(credential, payload, req)
            await self._claim_proof(credential.challenge.id, credential.challenge.expires)
            return replace(Receipt.success(credential.challenge.id), payer=payer)

        if isinstance(payload, ZoneCredentialPayload):
            from mpp.methods.tempo._zone import REDEMPTION_GRACE

            # As a hash: claim the withdrawal first so concurrent duplicates fail fast. It is
            # held through the longest grace any server grants (mppx), so an instance with a
            # longer grace on the same store can't redeem it again.
            zone_key = self._zone_withdrawal_key(payload)
            owner = await self._claim_replay(
                TEMPO_CHARGE_ZONE,
                zone_key,
                _replay_expires_ms(credential.challenge.expires, REDEMPTION_GRACE),
                replayed="Zone withdrawal has already been used",
            )
            try:
                tx_hash = await self._validate_zone(
                    payload,
                    req,
                    challenge_id=credential.challenge.id,
                    realm=credential.challenge.realm,
                    expires=credential.challenge.expires,
                )
            except (Exception, asyncio.CancelledError):
                await self._release_replay(TEMPO_CHARGE_ZONE, zone_key, owner)
                raise
            await self._commit_replay(TEMPO_CHARGE_ZONE, zone_key, owner)
            return Receipt.success(tx_hash)

        if isinstance(payload, HashCredentialPayload):
            hash_key = payload.hash.lower()
            owner = await self._claim_replay(
                TEMPO_CHARGE,
                hash_key,
                self._hash_replay_expires_ms(credential),
                replayed="Transaction hash already used",
                owner=credential.challenge.id,
            )
            try:
                receipt, sender = await self._validate_hash_and_sender(
                    payload,
                    req,
                    challenge_id=credential.challenge.id,
                    realm=credential.challenge.realm,
                    source=credential.source,
                    expires=credential.challenge.expires,
                )
            except (Exception, asyncio.CancelledError):
                await self._release_replay(TEMPO_CHARGE, hash_key, owner)
                raise
            await self._commit_replay(TEMPO_CHARGE, hash_key, owner)
            await self._record_counted_hash(
                payload.hash,
                credential.challenge.id,
                self._hash_replay_expires_ms(credential),
            )
            # Only final hash receipts need this lookup; validation stays receipt-only.
            if sender is None:
                return receipt
            funding_currency = await self._hash_funding_currency(payload.hash, sender, req)
            if funding_currency is None:
                return receipt
            return replace(receipt, funding_currency=funding_currency)
        receipt = await self._broadcast_transaction(
            payload,
            req,
            challenge_id=credential.challenge.id,
            realm=credential.challenge.realm,
            source=credential.source,
            expires=credential.challenge.expires,
            digest=credential.challenge.digest,
            replay_expires_ms=self._transaction_replay_expires_ms(credential),
        )
        funding_currency = _funding_currency(payload.signature, req)
        if funding_currency is None:
            return receipt
        return replace(receipt, funding_currency=funding_currency)

    async def verify(
        self,
        credential: Credential,
        request: dict[str, Any],
    ) -> Receipt:
        """Backward-compatible terminal charge hook.

        Equivalent to :meth:`broadcast`; prefer :meth:`validate` for the
        non-mutating pre-check and :meth:`broadcast` for settlement.
        """
        return await self.broadcast(credential, request)

    async def _hash_funding_currency(
        self, tx_hash: str, sender: str, request: ChargeRequest
    ) -> str | None:
        """Return the token ``sender`` spent on transaction ``tx_hash``'s payment route.

        Lookup failures, another signer and unrecognized routes leave the
        already verified payment without a funding currency.
        """
        try:
            transaction = await _rpc_call(
                self._get_rpc_url(),
                "eth_getTransactionByHash",
                [tx_hash],
                client=await self._get_client(),
            )
        except Exception:
            return None
        if not is_dict(transaction):
            return None
        from_addr = transaction.get("from")
        if not isinstance(from_addr, str) or from_addr.lower() != sender.lower():
            return None
        calls = _rpc_transaction_calls(transaction)
        if not calls:
            return None
        return _calls_funding_currency(calls, request)

    def _replay_ledger(self) -> ReplayLedger | None:
        """The ledger over this intent's store, or ``None`` while it has none."""
        if self._store is None:
            return None
        if self._ledger_cache is None or self._ledger_cache.store is not self._store:
            self._ledger_cache = ReplayLedger(self._store, name="tempo.charge")
        return self._ledger_cache

    async def _claim_replay(
        self,
        namespace: str,
        key: str,
        expires_ms: float,
        *,
        replayed: str,
        owner: str | None = None,
    ) -> str | None:
        """Claim replay ``key`` in ``namespace`` until ``expires_ms`` (mppx ``Store.tryClaim``);
        return the claim's owner, which :meth:`_release_replay` releases it with.

        A value an earlier release stored at the key still counts as claimed. Without an
        ``owner`` the claim gets a new one, so it can only be released by this attempt; a Credential
        passes its challenge's ID to also resume a claim its own earlier attempt left unknown.

        Raises:
            CredentialReplayedError: With ``replayed``, when the key is already claimed.
        """
        ledger = self._replay_ledger()
        if ledger is None:
            return None
        owner = uuid.uuid4().hex if owner is None else owner
        with _payment_stage.run("tryClaim"):
            claimed = await ledger.claim(namespace, key, owner, expires_ms)
        if claimed == "already":
            raise CredentialReplayedError(replayed)
        return owner

    async def _release_replay(self, namespace: str, key: str, owner: str | None) -> None:
        """Release a claim :meth:`_claim_replay` made, so a retry can claim the key again."""
        ledger = self._replay_ledger()
        if owner is not None and ledger is not None:
            await ledger.release(namespace, key, owner)

    async def _commit_replay(self, namespace: str, key: str, owner: str | None) -> None:
        """Keep a settled payment's claim for good. Best effort: the claim already blocks a
        replay until it expires, so a failed write only leaves it owned."""
        ledger = self._replay_ledger()
        if owner is not None and ledger is not None:
            with contextlib.suppress(Exception):
                await ledger.commit(namespace, key, owner)

    async def _record_counted_hash(
        self, tx_hash: str, challenge_id: str, expires_ms: float
    ) -> None:
        """Record that a verified hash payment counted ``tx_hash``, which this server broadcast
        for ``challenge_id``, for as long as its claim. Nothing else needs the record, so an
        ordinary hash payment takes no second entry in the store.

        mppx tells a hash payment's claim from a transaction attempt's by its missing owner,
        since it claims a hash only once verified. This server claims it first, with an owner,
        so it records the verified payment apart. Best effort: without the record, a retry of the
        transaction is answered as a replay.
        """
        ledger = self._replay_ledger()
        if ledger is not None and await self._is_own_broadcast(tx_hash, challenge_id):
            with contextlib.suppress(Exception):
                await ledger.claim(TEMPO_CHARGE_COUNTED, tx_hash.lower(), None, expires_ms)

    async def _transaction_replay_error(
        self, client: Any, tx_hash: str, challenge_id: str
    ) -> VerificationError:
        """The error for a transaction Credential whose hash is already claimed (mppx
        ``transactionReplayError``).

        A retry of a transaction this server broadcast for this challenge, which is onchain but
        whose transfer a hash payment already counted, fails verification. Anything else, a
        failed lookup included, is a replay: a transaction attempt in flight or already settled
        stays one even when its broadcast record could not be deleted.
        """
        reason = "Transaction hash already used"
        with contextlib.suppress(Exception):
            if await self._is_claimed(
                TEMPO_CHARGE_COUNTED, tx_hash.lower()
            ) and await self._is_own_broadcast(tx_hash, challenge_id):
                receipt = await self._get_transaction_receipt(client, tx_hash)
                if (
                    receipt is not None
                    and receipt.get("status") == "0x1"
                    and str(receipt.get("transactionHash")).lower() == tx_hash.lower()
                ):
                    return VerificationError(reason)
        return CredentialReplayedError(reason)

    async def _is_claimed(self, namespace: str, key: str, *, owner: str | None = None) -> bool:
        """Whether replay ``key`` holds a live claim, read without claiming it (mppx
        ``isHashUsed``). A claim ``owner`` left unknown is not one for that owner."""
        ledger = self._replay_ledger()
        return ledger is not None and await ledger.is_claimed(namespace, key, owner=owner)

    def _hash_replay_expires_ms(self, credential: Credential) -> float:
        """When a transaction's claim lapses: its challenge's expiry, plus the longest grace any
        server grants when the challenge carries the hash expiry grace marker (mppx), so a server
        with a longer grace on the same store can't redeem it again."""
        from mpp._credential_expiry import has_hash_expiry_grace
        from mpp.methods.tempo._zone import REDEMPTION_GRACE

        grace = REDEMPTION_GRACE if has_hash_expiry_grace(credential.challenge) else 0.0
        return _replay_expires_ms(credential.challenge.expires, grace)

    def _transaction_replay_expires_ms(self, credential: Credential) -> float:
        """When a transaction Credential's hash claims lapse. A server ``methodDetails.memo`` is
        shared by every Challenge of a route, so a transfer that paid this one would also satisfy
        a later one: its claims never expire (mppx). Otherwise as :meth:`_hash_replay_expires_ms`.
        """
        from mpp._parsing import ParseError, _b64_decode

        try:
            details = _b64_decode(credential.challenge.request).get("methodDetails")
        except ParseError:
            details = None
        if is_dict(details) and details.get("memo") is not None:
            return float(_NEVER_EXPIRES_MS)
        return self._hash_replay_expires_ms(credential)

    async def _ensure_hash_unused(self, tx_hash: str, challenge_id: str | None = None) -> None:
        if await self._is_claimed(TEMPO_CHARGE, tx_hash.lower(), owner=challenge_id):
            raise CredentialReplayedError("Transaction hash already used")

    @staticmethod
    def _hash_store_key(tx_hash: str) -> str:
        return TEMPO_CHARGE + tx_hash.lower()

    @staticmethod
    def _zone_withdrawal_key(payload: ZoneCredentialPayload) -> str:
        """Key a Zone withdrawal by its portal and sender tag, which identify it on Tempo."""
        from mpp.methods.tempo._zone import portal_address

        portal = portal_address(payload.zoneId).lower()
        return f"{portal}:{payload.senderTag.lower()}"

    @classmethod
    def _zone_withdrawal_store_key(cls, payload: ZoneCredentialPayload) -> str:
        return TEMPO_CHARGE_ZONE + cls._zone_withdrawal_key(payload)

    async def _ensure_zone_withdrawal_unused(self, payload: ZoneCredentialPayload) -> None:
        if await self._is_claimed(TEMPO_CHARGE_ZONE, self._zone_withdrawal_key(payload)):
            raise CredentialReplayedError("Zone withdrawal has already been used")

    async def _validate_zone(
        self,
        payload: ZoneCredentialPayload,
        request: ChargeRequest,
        challenge_id: str,
        realm: str,
        expires: str | None = None,
    ) -> str:
        """Verify a Zone withdrawal that settled on Tempo and return the settlement hash.

        The portal's ``WithdrawalProcessed`` event must show the withdrawal
        settled, and the withdrawal in the ``processWithdrawals`` calldata must pay
        the request's amount of its currency to its recipient, with no callback,
        under a memo bound to this challenge (the event carries no memo).

        A credential presented after its challenge's ``expires`` (within
        ``credential_grace``) must have settled in a block from before it.

        Raises:
            PaymentExpiredError: If the challenge expired and the withdrawal settled
                at or after its expiry.
        """
        from mpp.methods.tempo import _zone

        details = request.methodDetails
        if not _zone.is_accepted(details.zones, payload.zoneId):
            raise VerificationError("Zone is not accepted for this challenge.")
        if details.splits:
            raise VerificationError("Zone credentials do not support split payments.")

        portal = _zone.portal_address(payload.zoneId)
        await self._assert_rpc_chain_id(details.chainId)
        client = await self._get_client()
        receipt = await self._fetch_transaction_receipt(client, payload.hash)
        if receipt.get("status") != "0x1":
            raise VerificationError("Payment verification failed: settlement transaction reverted.")
        logs = receipt.get("logs")
        event = _zone.find_processed_event(
            logs if is_list(logs) else [], portal=portal, sender_tag=payload.senderTag
        )
        if event is None:
            raise VerificationError("Payment verification failed: Zone withdrawal not settled.")
        if not event.callback_success:
            raise VerificationError("Payment verification failed: Zone withdrawal bounced.")

        try:
            transaction = await _rpc_call(
                self._get_rpc_url(), "eth_getTransactionByHash", [payload.hash], client=client
            )
        except Exception as error:
            raise InternalPaymentError() from error
        calls = _rpc_transaction_calls(transaction) if is_dict(transaction) else None
        withdrawal = _zone.find_withdrawal(
            ((to, data) for to, _, data in calls or ()),
            portal=portal,
            sender_tag=payload.senderTag,
        )
        if (
            withdrawal is None
            or withdrawal.gas_limit != 0
            or withdrawal.to != request.recipient.lower()
            or withdrawal.token != request.currency.lower()
            # Numeric, as hash verification compares amounts: "01" pays 1.
            or withdrawal.amount != int(request.amount)
        ):
            raise VerificationError("Payment verification failed: Zone withdrawal not found.")
        # The sender tag doesn't commit to what was paid, so the settled event must
        # describe this very withdrawal.
        if (
            event.to != withdrawal.to
            or event.token != withdrawal.token
            or event.amount != withdrawal.amount
        ):
            raise VerificationError(
                "Payment verification failed: Zone settlement does not match the withdrawal."
            )
        self._assert_challenge_bound_memo(
            [MatchedTransferLog(kind="memo", memo=withdrawal.memo)],
            challenge_id=challenge_id,
            realm=realm,
            push=True,
        )
        # Presented after expiry, within the grace: only a settlement from before the
        # expiry pays this challenge.
        if expires is not None and _challenge_expired(expires):
            await self._assert_settled_before(client, receipt, expires)
        tx_hash = receipt.get("transactionHash")
        return tx_hash if isinstance(tx_hash, str) else payload.hash

    async def _assert_settled_before(
        self, client: httpx.AsyncClient, receipt: dict[str, Any], expires: str
    ) -> None:
        """Refuse a payment whose block is not from before a challenge's expiry.

        Shared by late ``hash`` and ``zone`` credentials; see ``credential_grace``.
        """
        expires_ms = datetime.fromisoformat(expires.replace("Z", "+00:00")).timestamp() * 1000
        block_number = receipt.get("blockNumber")
        try:
            block = await _rpc_call(
                self._get_rpc_url(), "eth_getBlockByNumber", [block_number, False], client=client
            )
            timestamp = int(block["timestamp"], 16)
        except Exception as error:
            raise InternalPaymentError() from error
        if timestamp * 1000 >= expires_ms:
            raise PaymentExpiredError(expires)

    async def _ensure_proof_unused(self, challenge_id: str) -> None:
        if await self._is_claimed(TEMPO_PROOF, challenge_id):
            raise CredentialReplayedError("Proof credential has already been used")

    async def _claim_proof(self, challenge_id: str, expires: str | None) -> None:
        """Claim a challenge's proof once, keeping the claim until the challenge expires."""
        ledger = self._replay_ledger()
        if ledger is None:
            return
        if expires is not None and _challenge_expired(expires):
            raise VerificationError("Request has expired")
        # Keep the claim past expiry so a verifier whose clock runs behind cannot accept the
        # proof again after the claim lapses. A proof is single use: no owner, never released.
        claimed = await ledger.claim(
            TEMPO_PROOF, challenge_id, None, _replay_expires_ms(expires, _PROOF_CLAIM_GRACE)
        )
        if claimed == "already":
            raise CredentialReplayedError("Proof credential has already been used")

    async def _validate_proof(
        self, credential: Credential, payload: ProofCredentialPayload, request: ChargeRequest
    ) -> str:
        """Verify a zero-amount proof against its source and return the payer (lowercase).

        As mppx, the proof must be signed by the source account itself, or by an
        access key the source account has authorized, not revoked and not expired
        (bare or wrapped in a Keychain envelope naming the source). The source
        account's own key counts only while it has no config commitment: an account
        that registered a TIP-1107 config has retired its root key. A TIP-1165
        pre-authorized signature may also come from an access key the chain has not
        registered yet (see :meth:`_verify_pre_authorized`).
        """
        from eth_utils.address import is_address

        from mpp.methods.tempo._pre_authorized import is_pre_authorized
        from mpp.methods.tempo._proof import proof_hash, recover_proof_signer

        if credential.source is None:
            raise VerificationError("Proof credential must include a source.")
        chain_id = request.methodDetails.chainId
        source = parse_pkh_source(credential.source)
        if source is None or source.chain_id != chain_id or not is_address(source.address):
            raise VerificationError("Proof credential source is invalid.")
        digest = proof_hash(
            account=source.address,
            chain_id=chain_id,
            challenge_id=credential.challenge.id,
            realm=credential.challenge.realm,
        )
        payer = source.address.lower()
        if is_pre_authorized(payload.signature):
            if not await self._verify_pre_authorized(
                payload.signature, account=source.address, digest=digest, chain_id=chain_id
            ):
                raise VerificationError("Proof signature does not match source.")
            return payer
        signer = recover_proof_signer(payload.signature, account=source.address, digest=digest)
        if signer is not None and not signer.keychain and signer.address.lower() == payer:
            if not await self._has_no_config_commitment(source.address, chain_id):
                raise VerificationError("Proof signature does not match source.")
            return payer
        if signer is None or not await self._is_active_access_key(
            source.address, signer.address, chain_id
        ):
            raise VerificationError("Proof signature does not match source.")
        return payer

    async def _verify_pre_authorized(
        self, signature: str, *, account: str, digest: bytes, chain_id: int
    ) -> bool:
        """Verify a TIP-1165 pre-authorized proof signature, as viem's ``allowAccessKey`` mode.

        An active registered access key verifies through its Keychain signature alone.
        Otherwise the bundled key authorization must still be able to register the key:
        the account's active root key signed it for this chain, it is unexpired and
        registrable, its witness is unburned, and the key was never registered or revoked.
        A reverted read fails verification; a failed RPC request raises
        :class:`~mpp.errors.InternalPaymentError`.
        """
        from mpp.methods.tempo import _pre_authorized as pre_authorized
        from mpp.methods.tempo._proof import recover_proof_signer

        auth = pre_authorized.unwrap(signature)
        if auth is None or auth.user != account.lower():
            return False

        # Registered path: an active registered access key needs no authorization.
        signer = recover_proof_signer("0x" + auth.keychain.hex(), account=account, digest=digest)
        if (
            signer is not None
            and signer.keychain
            and await self._is_active_access_key(account, signer.address, chain_id)
        ):
            return True

        if not pre_authorized.is_signed_by_key(auth, account=account, digest=digest):
            return False
        if not pre_authorized.is_registrable(auth, account):
            return False
        # Root signatures are primitive (``unwrap`` declines others), so SignatureVerifier
        # checks them; the key must also never have been registered or revoked.
        await self._assert_rpc_chain_id(chain_id)
        if auth.chain_id != chain_id:
            return False
        key_data = "0x" + GET_KEY_SELECTOR + _strip_0x(account).lower().zfill(64)
        key_data += _strip_0x(auth.key_id).zfill(64)
        block, root_valid, root_active, key_id_active, key, burned = await asyncio.gather(
            self._latest_block_timestamp(),
            self._read_contract(
                pre_authorized.SIGNATURE_VERIFIER,
                pre_authorized.encode_verify(account, auth.sign_payload, auth.root_signature),
            ),
            # A configuration commitment retires the account's root key.
            self._read_contract(
                ACCOUNT_KEYCHAIN, pre_authorized.encode_is_admin_key(account, account)
            ),
            # `authorizeKey` refuses a retired root key as an access key.
            self._read_contract(
                ACCOUNT_KEYCHAIN, pre_authorized.encode_is_admin_key(auth.key_id, auth.key_id)
            ),
            self._read_contract(ACCOUNT_KEYCHAIN, key_data),
            self._read_contract(
                ACCOUNT_KEYCHAIN,
                pre_authorized.encode_is_witness_burned(account, auth.witness),
            )
            if auth.witness is not None
            else _false_word(),
        )
        if auth.expiry is not None and auth.expiry <= block:
            return False
        if not (_is_true(root_valid) and _is_true(root_active) and _is_true(key_id_active)):
            return False
        if key is None or burned is None or not _is_false(burned):
            return False
        try:
            _, key_id, _, _, revoked = decode(["uint8", "address", "uint64", "bool", "bool"], key)
        except (DecodingError, ValueError, OverflowError):
            return False
        # The access key was never registered and never revoked.
        return str(key_id).lower() == ZERO_ADDRESS and not revoked

    async def _read_contract(self, to: str, data: str) -> bytes | None:
        """``eth_call`` at the latest block: the return data, or ``None`` if it reverts.

        A failed request, or a JSON-RPC error other than a revert (such as a rate limit),
        raises :class:`~mpp.errors.InternalPaymentError`.
        """
        try:
            result = await _rpc_call(
                self._get_rpc_url(),
                "eth_call",
                [{"to": to, "data": data}, "latest"],
                client=await self._get_client(),
            )
        except RpcError as error:
            detail = error.response.get("error")
            code = detail.get("code") if is_dict(detail) else None
            message = detail.get("message") if is_dict(detail) else None
            if code in _EXECUTION_ERROR_CODES or (
                isinstance(message, str) and "revert" in message.lower()
            ):
                return None
            raise InternalPaymentError() from error
        except Exception as error:
            raise InternalPaymentError() from error
        try:
            return bytes.fromhex(_strip_0x(str(result)))
        except ValueError:
            return None

    async def _latest_block_timestamp(self) -> int:
        """The latest block's timestamp; a failed read raises ``InternalPaymentError``."""
        try:
            block = await _rpc_call(
                self._get_rpc_url(),
                "eth_getBlockByNumber",
                ["latest", False],
                client=await self._get_client(),
            )
            return int(block["timestamp"], 16)
        except Exception as error:
            raise InternalPaymentError() from error

    async def _has_no_config_commitment(self, account: str, chain_id: int) -> bool:
        """Whether ``account`` has no TIP-1107 config commitment, so its root key is active.

        A chain without the configurable account precompile answers no data: no commitment.
        A failed read is never taken to be zero: it raises
        :class:`~mpp.errors.InternalPaymentError`, so a valid proof is not reported as a
        bad signature while the RPC is down.
        """
        from mpp.methods.tempo.session._configurable import (
            CONFIGURABLE_ACCOUNT_ADDRESS,
            encode_get_config_commitment,
        )

        await self._assert_rpc_chain_id(chain_id)
        try:
            result = await _rpc_call(
                self._get_rpc_url(),
                "eth_call",
                [
                    {
                        "to": CONFIGURABLE_ACCOUNT_ADDRESS,
                        "data": encode_get_config_commitment(account),
                    },
                    "latest",
                ],
                client=await self._get_client(),
            )
            raw = bytes.fromhex(_strip_0x(str(result)))
        except Exception as error:
            raise InternalPaymentError() from error
        if not raw:
            return True
        return len(raw) == 32 and int.from_bytes(raw, "big") == 0

    async def _is_active_access_key(self, account: str, access_key: str, chain_id: int) -> bool:
        """Whether ``access_key`` is an unrevoked, unexpired access key of ``account``."""
        await self._assert_rpc_chain_id(chain_id)
        data = "0x" + GET_KEY_SELECTOR + _strip_0x(account).lower().zfill(64)
        data += _strip_0x(access_key).lower().zfill(64)
        try:
            result = await _rpc_call(
                self._get_rpc_url(),
                "eth_call",
                [{"to": ACCOUNT_KEYCHAIN, "data": data}, "latest"],
                client=await self._get_client(),
            )
            _, _, expiry, _, revoked = decode(
                ["uint8", "address", "uint64", "bool", "bool"], bytes.fromhex(_strip_0x(result))
            )
        except Exception:
            return False
        return not revoked and expiry > int(time.time())

    def _parse_hash_credential_source(
        self, source: str | None, expected_chain_id: int
    ) -> str | None:
        """Parse a hash credential source.

        Returns ``None`` if absent, the address for a ``did:pkh:eip155`` DID
        matching ``expected_chain_id``, else raises ``VerificationError``.
        """
        if source is None:
            return None
        parsed = parse_pkh_source(source)
        if parsed is None or parsed.chain_id != expected_chain_id:
            raise VerificationError("Hash credential source is invalid.")
        return parsed.address

    @staticmethod
    def _transaction_payer(raw_tx: str, source: str | None, chain_id: int) -> str | None:
        """Return a transaction credential's sender, binding its source if present.

        With a ``source``, it must be a ``did:pkh:eip155`` DID on ``chain_id``
        naming the account the transaction debits, else raises
        ``VerificationError``. Returns the lowercase sender address, or
        ``None`` if it cannot be derived and no source was given.
        """
        sender = _transaction_sender(raw_tx)
        if source is None:
            return sender
        parsed = parse_pkh_source(source)
        if parsed is None or parsed.chain_id != chain_id:
            raise VerificationError("Transaction credential source is invalid.")
        if sender is None or sender != parsed.address.lower():
            raise VerificationError("Transaction credential source does not match the sender.")
        return sender

    def _sender_authorized(
        self,
        from_address: str,
        expected_sender: str | None,
        source: str | None,
        validate_sender: ValidateSender | None,
        *,
        settlement_senders: tuple[str, ...] = (),
        transaction_sender: object = None,
    ) -> bool:
        """Whether ``from_address`` is an acceptable transfer sender.

        Matches when no expected sender is set or it equals ``from_address``.
        On a mismatch, an optional ``validate_sender`` callback may authorize it.
        """
        if not expected_sender or from_address.lower() == expected_sender.lower():
            return True
        # A settlement contract (the machine-token swapper) sends the transfer on behalf of
        # the transaction sender, which must then be the expected sender (mppx).
        if (
            from_address.lower() in settlement_senders
            and isinstance(transaction_sender, str)
            and transaction_sender.lower() == expected_sender.lower()
        ):
            return True
        if validate_sender is None:
            return False
        return bool(
            validate_sender(
                SenderValidation(
                    expected_sender=expected_sender,
                    sender=from_address,
                    source=source,
                )
            )
        )

    async def _validate_hash(
        self,
        payload: HashCredentialPayload,
        request: ChargeRequest,
        challenge_id: str,
        realm: str,
        source: str | None = None,
        expires: str | None = None,
    ) -> Receipt:
        """Validate a transaction hash without consuming its replay key.

        The receipt's ``payer`` is the account the matched transfers debited,
        or ``None`` if they came from different senders.
        """
        receipt, _ = await self._validate_hash_and_sender(
            payload, request, challenge_id=challenge_id, realm=realm, source=source, expires=expires
        )
        return receipt

    async def _validate_hash_and_sender(
        self,
        payload: HashCredentialPayload,
        request: ChargeRequest,
        challenge_id: str,
        realm: str,
        source: str | None = None,
        expires: str | None = None,
    ) -> tuple[Receipt, str | None]:
        """Validate a transaction hash and return its receipt and expected sender.

        The expected sender is the credential source's address, or else the
        transaction receipt's ``from``, as in mppx. A credential presented after its
        challenge's ``expires`` (within ``credential_grace``) must name a transaction
        mined in a block from before it.

        Raises:
            PaymentExpiredError: If the challenge expired and the transaction was mined
                at or after its expiry.
        """
        source_address = self._parse_hash_credential_source(source, request.methodDetails.chainId)

        await self._assert_rpc_chain_id(request.methodDetails.chainId)
        client = await self._get_client()
        receipt_data = await self._fetch_transaction_receipt(client, payload.hash)
        matched_logs = self._verify_receipt_transfers(
            receipt_data,
            request,
            challenge_id=challenge_id,
            realm=realm,
            source=source,
            source_address=source_address,
            validate_sender=self._validate_sender,
            push=True,
        )
        # Presented after expiry, within the grace: only a transaction mined before the
        # expiry pays this challenge.
        if expires is not None and _challenge_expired(expires):
            await self._assert_settled_before(client, receipt_data, expires)

        senders = {matched_log.sender for matched_log in matched_logs}
        payer = senders.pop() if len(senders) == 1 else None
        receipt_from = receipt_data.get("from")
        sender = source_address or (receipt_from if isinstance(receipt_from, str) else None)
        return replace(Receipt.success(payload.hash), payer=payer), sender

    def _requires_bound_memo(
        self,
        request: ChargeRequest,
        digest: str | None = None,
    ) -> bool:
        """Return whether a pull transaction must carry this challenge's attribution memo.

        Sponsored pull charges (feePayer=True with a configured fee payer)
        without a body digest may carry a server-specified memo instead of an
        attribution memo, matching mppx. Unsponsored pull charges, body-bound
        challenges, and all push charges require a challenge-bound memo.
        """
        if digest is not None:
            return True
        return not (
            request.methodDetails.feePayer
            and (self.fee_payer is not None or self.remote_fee_payer is not None)
        )

    def _assert_challenge_bound_memo(
        self,
        matched_logs: list[MatchedTransferLog],
        challenge_id: str,
        realm: str,
        is_bound: Callable[[str], bool] | None = None,
        push: bool = False,
        *,
        required: bool = True,
    ) -> None:
        """Require a challenge-bound memo and reject conflicting attribution.

        Every matched transfer carrying an MPP attribution memo must be bound to
        this challenge and realm; otherwise one split payment could authorize
        another challenge after this challenge's replay marker expires. Plain
        transfers and non-MPP memos remain allowed. A fixed split memo cannot
        exempt a transfer that is attributed to another challenge.
        """
        from mpp.methods.tempo._attribution import bound_memo_matcher, is_mpp_memo

        bound = False
        for matched_log in matched_logs:
            memo = matched_log.memo if matched_log.kind == "memo" else None
            if memo is None or not is_mpp_memo(memo):
                continue
            # Hash the expected realm and challenge ID once, on the first attribution memo.
            if is_bound is None:
                is_bound = bound_memo_matcher(challenge_id, realm)
            if not is_bound(memo):
                raise _memo_not_bound(push)
            bound = True
        if required and not bound:
            # The transfer already settled to the recipient, so another payment
            # would not help this credential.
            raise _memo_not_bound(push)

    async def _fetch_transaction_receipt(self, client: Any, tx_hash: str) -> dict[str, Any]:
        receipt_data = await self._get_transaction_receipt(client, tx_hash)
        if receipt_data is None:
            raise InternalPaymentError() from RuntimeError("Transaction not found")
        return receipt_data

    async def _get_transaction_receipt(self, client: Any, tx_hash: str) -> dict[str, Any] | None:
        """Return the receipt for ``tx_hash``, or ``None`` if it is not yet available."""
        rpc_url = self._get_rpc_url()
        try:
            receipt_data = await _rpc_call(
                rpc_url, "eth_getTransactionReceipt", [tx_hash], client=client
            )
        except Exception as err:
            raise InternalPaymentError() from err

        # A missing receipt may be a pending transaction, so it does not prove
        # the payment invalid.
        if not receipt_data:
            return None
        if not is_dict(receipt_data):
            raise InternalPaymentError() from RuntimeError("Invalid transaction receipt")

        return receipt_data

    async def _recover_broadcast_receipt(
        self,
        client: Any,
        raw_tx: str,
        tx_hash: str,
        request: ChargeRequest,
        challenge_id: str,
        realm: str,
        deadline: float,
        error: Exception,
        *,
        bound_memo_required: bool = True,
    ) -> Receipt:
        """Verify a broadcast transaction whose outcome is unknown.

        Polls for the receipt of ``tx_hash`` every ``RECEIPT_POLL_INTERVAL``
        until ``deadline`` (a ``time.monotonic()`` value), or until the
        transaction's ``valid_before`` (plus ``VALID_BEFORE_GRACE``) passes and
        it can no longer be included. Each lookup is bounded by the time left.
        When the validity cap ends polling, or has already passed, one final
        lookup still runs, since a transaction mined before expiry may have a
        late receipt. Raises the original broadcast ``error`` if no receipt
        arrives or a lookup fails.
        """
        poll_deadline = deadline
        valid_before = _transaction_valid_before(raw_tx)
        if valid_before is not None:
            expiry = time.monotonic() + valid_before + VALID_BEFORE_GRACE - time.time()
            poll_deadline = min(deadline, expiry)
        receipt_data = None
        lookup_failed = False
        while (remaining := poll_deadline - time.monotonic()) > 0:
            try:
                receipt_data = await asyncio.wait_for(
                    self._get_transaction_receipt(client, tx_hash), remaining
                )
            except Exception:
                lookup_failed = True
                break
            if receipt_data is not None:
                break
            await asyncio.sleep(min(RECEIPT_POLL_INTERVAL, poll_deadline - time.monotonic()))
        if receipt_data is None and not lookup_failed and poll_deadline < deadline:
            remaining = deadline - time.monotonic()
            try:
                receipt_data = await asyncio.wait_for(
                    self._get_transaction_receipt(client, tx_hash),
                    remaining if remaining > 0 else RECEIPT_POLL_INTERVAL,
                )
            except Exception:
                receipt_data = None
        if receipt_data is None:
            raise error

        return self._verify_recovered_receipt(
            receipt_data,
            tx_hash,
            request,
            challenge_id=challenge_id,
            realm=realm,
            bound_memo_required=bound_memo_required,
        )

    async def _lookup_broadcast_receipt(
        self,
        client: Any,
        tx_hash: str,
        request: ChargeRequest,
        challenge_id: str,
        realm: str,
        deadline: float,
        error: Exception,
        *,
        bound_memo_required: bool = True,
    ) -> Receipt:
        """Verify a transaction whose broadcast returned a definitive-looking error.

        The node may have included the transaction before its reply failed, so
        one receipt lookup, bounded by the time left before ``deadline``, runs
        before giving up. Raises the original broadcast ``error`` if no receipt
        is found or the lookup fails.
        """
        remaining = deadline - time.monotonic()
        try:
            receipt_data = await asyncio.wait_for(
                self._get_transaction_receipt(client, tx_hash),
                remaining if remaining > 0 else RECEIPT_POLL_INTERVAL,
            )
        except Exception:
            receipt_data = None
        if receipt_data is None:
            raise error

        return self._verify_recovered_receipt(
            receipt_data,
            tx_hash,
            request,
            challenge_id=challenge_id,
            realm=realm,
            bound_memo_required=bound_memo_required,
        )

    def _verify_recovered_receipt(
        self,
        receipt_data: dict[str, Any],
        tx_hash: str,
        request: ChargeRequest,
        challenge_id: str,
        realm: str,
        *,
        bound_memo_required: bool = True,
    ) -> Receipt:
        """Verify a receipt found after a failed broadcast belongs to ``tx_hash``."""
        receipt_tx_hash = receipt_data.get("transactionHash")
        if not isinstance(receipt_tx_hash, str) or receipt_tx_hash.lower() != tx_hash.lower():
            raise VerificationError("Receipt transaction hash does not match submitted transaction")
        _assert_not_reverted(receipt_data, tx_hash)

        self._verify_receipt_transfers(
            receipt_data,
            request,
            challenge_id=challenge_id,
            realm=realm,
            bound_memo_required=bound_memo_required,
        )
        return Receipt.success(tx_hash)

    def _verify_receipt_transfers(
        self,
        receipt_data: dict[str, Any],
        request: ChargeRequest,
        challenge_id: str,
        realm: str,
        source: str | None = None,
        source_address: str | None = None,
        validate_sender: ValidateSender | None = None,
        push: bool = False,
        bound_memo_required: bool = True,
    ) -> list[MatchedTransferLog]:
        """Match the receipt's transfers to the request and check their attribution.

        With ``push`` (hash credentials), the primary transfer must carry this
        challenge's attribution memo, and transfers carrying another challenge's
        attribution memo are skipped rather than matched, as in mppx.
        """
        from mpp.methods.tempo._attribution import bound_memo_matcher, is_mpp_memo

        # Hash the expected realm and challenge ID once per verification.
        bound_memo = bound_memo_matcher(challenge_id, realm)
        if receipt_data.get("status") == "0x0":
            raise _TransactionReverted("Transaction reverted")
        if receipt_data.get("status") != "0x1":
            raise VerificationError("Invalid transaction receipt status")

        # Bind the transfer sender only when a credential source is present;
        # no source means no sender filtering.
        expected_sender = source_address
        matched_logs = self._verify_transfer_logs(
            receipt_data,
            request,
            expected_sender=expected_sender,
            source=source,
            validate_sender=validate_sender,
            is_bound=bound_memo,
            settlement_senders=_settlement_senders(request),
            push=push,
        )
        if not matched_logs:
            raise VerificationError(
                "Transaction must contain a Transfer log matching request parameters"
            )

        self._assert_challenge_bound_memo(
            matched_logs,
            challenge_id=challenge_id,
            realm=realm,
            is_bound=bound_memo,
            push=push,
            required=bound_memo_required,
        )

        # A neutral leg cannot be assigned to one of several challenges in a
        # batched receipt. Require every leg to be bound in that case, so two
        # charges cannot share a single plain or fixed-memo transfer.
        def is_bound(memo: str | None) -> bool:
            return memo is not None and bound_memo(memo)

        if any(not is_bound(log.memo) for log in matched_logs):
            for log in receipt_data.get("logs", []):
                topics = log.get("topics", [])
                if (
                    log.get("address", "").lower() == request.currency.lower()
                    and len(topics) == 4
                    and topics[0] == TRANSFER_WITH_MEMO_TOPIC
                    and is_mpp_memo(topics[3])
                    and not is_bound(topics[3])
                ):
                    raise CredentialReplayedError("Unbound split leg in a multi-challenge receipt")

        return matched_logs

    def _verify_single_transfer_log(
        self,
        receipt: dict[str, Any],
        currency: str,
        recipient: str,
        amount: int,
        memo: bytes | None,
        expected_sender: str | None = None,
        source: str | None = None,
        validate_sender: ValidateSender | None = None,
        settlement_senders: tuple[str, ...] = (),
    ) -> list[MatchedTransferLog]:
        """Check if receipt contains matching Transfer/TransferWithMemo logs.

        Returns matched logs in priority order, with memo logs before plain
        transfers so downstream verification can inspect the memo.
        """
        memo_matches: list[MatchedTransferLog] = []
        transfer_matches: list[MatchedTransferLog] = []

        for log in receipt.get("logs", []):
            if log.get("address", "").lower() != currency.lower():
                continue
            topics = log.get("topics", [])
            if len(topics) < 3:
                continue

            event_topic = topics[0]
            from_address = "0x" + topics[1][-40:]
            to_address = "0x" + topics[2][-40:]

            # A transfer from a Zone portal settles a Zone withdrawal, which only its
            # zone credential redeems (mppx); see _is_zone_settlement_transfer.
            if _is_zone_settlement_transfer(from_address):
                continue
            if to_address.lower() != recipient.lower():
                continue

            if event_topic == TRANSFER_WITH_MEMO_TOPIC:
                if len(topics) < 4:
                    continue
                data = log.get("data", "0x")
                if len(data) < 66:
                    continue
                log_amount = int(data[2:66], 16)
                if log_amount != amount:
                    continue
                log_memo = topics[3]
                if memo is not None:
                    expected_memo_hex = "0x" + memo.hex()
                    if log_memo.lower() != expected_memo_hex.lower():
                        continue
                if not self._sender_authorized(
                    from_address,
                    expected_sender,
                    source,
                    validate_sender,
                    settlement_senders=settlement_senders,
                    transaction_sender=receipt.get("from"),
                ):
                    continue
                memo_matches.append(
                    MatchedTransferLog(
                        kind="memo",
                        memo=log_memo,
                        sender=_transfer_payer(from_address, receipt, settlement_senders),
                    )
                )
            elif event_topic == TRANSFER_TOPIC:
                if memo is not None:
                    continue
                data = log.get("data", "0x")
                if len(data) >= 66:
                    log_amount = int(data, 16)
                    if log_amount == amount and self._sender_authorized(
                        from_address,
                        expected_sender,
                        source,
                        validate_sender,
                        settlement_senders=settlement_senders,
                        transaction_sender=receipt.get("from"),
                    ):
                        transfer_matches.append(
                            MatchedTransferLog(
                                kind="transfer",
                                sender=_transfer_payer(from_address, receipt, settlement_senders),
                            )
                        )

        return memo_matches + transfer_matches

    def _verify_transfer_logs(
        self,
        receipt: dict[str, Any],
        request: ChargeRequest,
        expected_sender: str | None = None,
        source: str | None = None,
        validate_sender: ValidateSender | None = None,
        is_bound: Callable[[str], bool] | None = None,
        settlement_senders: tuple[str, ...] = (),
        push: bool = False,
    ) -> list[MatchedTransferLog]:
        """Check if receipt contains matching Transfer or TransferWithMemo logs.

        Returns the payment legs. Empty list means no match. With ``is_bound``
        (this challenge's attribution memo matcher), legs bound to this
        challenge are chosen over interchangeable logs, so unrelated transfers
        in the same transaction (e.g. a batched payment for another challenge)
        are not mistaken for this payment.

        With ``push`` (hash credentials), as in mppx, the primary transfer must
        carry this challenge's attribution memo, and a split without a fixed memo
        never counts a transfer carrying another challenge's attribution memo.
        """
        from mpp.methods.tempo._attribution import is_mpp_memo

        def bound(memo: str) -> bool:
            return is_bound is not None and is_bound(memo)

        def is_foreign(memo: str) -> bool:
            return is_bound is not None and is_mpp_memo(memo) and not bound(memo)

        expected = get_transfers(
            int(request.amount),
            request.recipient,
            _primary_memo(request),
            request.methodDetails.splits,
        )

        if len(expected) == 1:
            t = expected[0]
            matches = self._verify_single_transfer_log(
                receipt,
                request.currency,
                t.recipient,
                t.amount,
                t.memo,
                expected_sender,
                source,
                validate_sender,
                settlement_senders,
            )
            # Prefer legs bound to this challenge over interchangeable logs,
            # e.g. an equal transfer for another challenge in the same batch.
            bound_matches = [
                match
                for match in matches
                if match.kind == "memo" and match.memo is not None and bound(match.memo)
            ]
            return bound_matches or matches

        # Multi-transfer: order-insensitive matching. The primary comes first; a
        # push payment's primary must carry this challenge's memo, so match it, like
        # fixed-memo splits, before the wildcards that could consume its log.
        sorted_expected = sorted(
            enumerate(expected),
            key=lambda item: 0 if item[1].memo or (push and item[0] == 0) else 1,
        )
        logs: list[Any] = receipt.get("logs", [])
        indexed_logs = list(enumerate(logs))
        # TIP-20 emits Transfer and TransferWithMemo for one movement. Pair by
        # token, sender, recipient and amount, retaining the memo for attribution.
        # Count multiplicities rather than adjacency so routed payments work too.
        companions: dict[tuple[str, ...], list[int]] = {}
        for index, log in indexed_logs:
            topics = log.get("topics", [])
            if len(topics) == 3 and topics[0] == TRANSFER_TOPIC:
                key = tuple(
                    value.lower()
                    for value in (
                        log.get("address", ""),
                        topics[1],
                        topics[2],
                        log.get("data", "0x"),
                    )
                )
                companions.setdefault(key, []).append(index)
        paired: set[int] = set()
        for _, log in indexed_logs:
            topics = log.get("topics", [])
            if len(topics) == 4 and topics[0] == TRANSFER_WITH_MEMO_TOPIC:
                key = tuple(
                    value.lower()
                    for value in (
                        log.get("address", ""),
                        topics[1],
                        topics[2],
                        log.get("data", "0x"),
                    )
                )
                if candidates := companions.get(key):
                    paired.add(candidates.pop())
        indexed_logs = [(index, log) for index, log in indexed_logs if index not in paired]

        # Prefer memo logs so memo-less transfers still preserve attribution
        # memos for challenge binding verification when both log types exist.
        # Among memo logs, prefer ones bound to this challenge and try memos
        # bound elsewhere last, so interchangeable legs don't pick them.
        def log_rank(item: tuple[int, dict[str, Any]]) -> int:
            topics = item[1].get("topics") or [None]
            if topics[0] != TRANSFER_WITH_MEMO_TOPIC or len(topics) < 4:
                return 2
            memo = topics[3]
            if not isinstance(memo, str):
                return 1
            if bound(memo):
                return 0
            if is_foreign(memo):
                return 3
            return 1

        indexed_logs.sort(key=log_rank)
        used_logs: set[int] = set()
        all_matches: list[MatchedTransferLog] = []

        for transfer_index, transfer in sorted_expected:
            require_bound = push and transfer_index == 0
            found = False
            # A log with this transfer's recipient and amount whose memo is not
            # bound to this challenge, which a push payment can't count.
            unbound = False
            for log_idx, log in indexed_logs:
                if log_idx in used_logs:
                    continue
                if log.get("address", "").lower() != request.currency.lower():
                    continue

                topics = log.get("topics", [])
                if len(topics) < 3:
                    continue

                event_topic = topics[0]
                from_addr = "0x" + topics[1][-40:]
                to_addr = "0x" + topics[2][-40:]

                if _is_zone_settlement_transfer(from_addr):
                    continue
                if to_addr.lower() != transfer.recipient.lower():
                    continue

                if transfer.memo is not None:
                    if event_topic != TRANSFER_WITH_MEMO_TOPIC:
                        continue
                    if len(topics) < 4:
                        continue
                    data = log.get("data", "0x")
                    if len(data) < 66:
                        continue
                    log_amount = int(data[2:66], 16)
                    memo_topic = topics[3]
                    expected_hex = "0x" + transfer.memo.hex()
                    if (
                        log_amount == transfer.amount
                        and memo_topic.lower() == expected_hex.lower()
                        and self._sender_authorized(
                            from_addr,
                            expected_sender,
                            source,
                            validate_sender,
                            settlement_senders=settlement_senders,
                            transaction_sender=receipt.get("from"),
                        )
                    ):
                        used_logs.add(log_idx)
                        all_matches.append(
                            MatchedTransferLog(
                                kind="memo",
                                memo=memo_topic,
                                sender=_transfer_payer(from_addr, receipt, settlement_senders),
                            )
                        )
                        found = True
                        break
                else:
                    data = log.get("data", "0x")
                    if event_topic == TRANSFER_WITH_MEMO_TOPIC:
                        if len(topics) < 4:
                            continue
                        if len(data) < 66:
                            continue
                        log_amount = int(data[2:66], 16)
                        if log_amount != transfer.amount:
                            continue
                        # Another challenge's attribution memo never counts toward
                        # this push payment, and its primary needs this challenge's.
                        if (
                            push
                            and not bound(topics[3])
                            and (require_bound or is_mpp_memo(topics[3]))
                        ):
                            unbound = True
                            continue
                        if self._sender_authorized(
                            from_addr,
                            expected_sender,
                            source,
                            validate_sender,
                            settlement_senders=settlement_senders,
                            transaction_sender=receipt.get("from"),
                        ):
                            used_logs.add(log_idx)
                            all_matches.append(
                                MatchedTransferLog(
                                    kind="memo",
                                    memo=topics[3],
                                    sender=_transfer_payer(from_addr, receipt, settlement_senders),
                                )
                            )
                            found = True
                            break
                    elif event_topic == TRANSFER_TOPIC:
                        if len(data) < 66:
                            continue
                        log_amount = int(data, 16)
                        if log_amount != transfer.amount:
                            continue
                        if require_bound:
                            unbound = True
                            continue
                        if self._sender_authorized(
                            from_addr,
                            expected_sender,
                            source,
                            validate_sender,
                            settlement_senders=settlement_senders,
                            transaction_sender=receipt.get("from"),
                        ):
                            used_logs.add(log_idx)
                            all_matches.append(
                                MatchedTransferLog(
                                    kind="transfer",
                                    sender=_transfer_payer(from_addr, receipt, settlement_senders),
                                )
                            )
                            found = True
                            break

            if not found:
                if unbound:
                    raise _memo_not_bound(push)
                return []

        return all_matches

    async def _broadcast_transaction(
        self,
        payload: TransactionCredentialPayload,
        request: ChargeRequest,
        challenge_id: str,
        realm: str,
        source: str | None = None,
        expires: str | None = None,
        digest: str | None = None,
        replay_expires_ms: float | None = None,
    ) -> Receipt:
        """Verify and submit a signed transaction.

        Its replay keys are claimed until ``replay_expires_ms`` (Unix milliseconds; default:
        the challenge's expiry).

        Pre-validates the transaction contains the expected TIP-20 transfer call
        before broadcasting. For sponsored transactions (methodDetails.feePayer
        = True), co-signs locally if a fee payer account is configured, otherwise
        asks the hosted fee payer to co-sign with ``eth_fillTransaction``, then
        simulates and broadcasts the co-signed transaction itself. The hosted
        service must still authorize its callers and enforce its own spending
        limits: the signature it returns is broadcastable independently of
        this SDK. For regular transactions, submits directly.

        Before any sponsor admission or broadcast, looks up the transaction's receipt: a
        transaction already included onchain settles only as this server's own earlier
        broadcast for this challenge, and is otherwise refused as replayed (mppx). That
        record is written right before each send, and nothing is sent if it can't be.
        """
        bound_memo_required = self._requires_bound_memo(request, digest)
        legs = self._validate_transaction_payload(payload.signature, request)
        if legs is not None:
            # Reject unbound or conflicting MPP memos before any funds move.
            self._assert_challenge_bound_memo(
                legs,
                challenge_id=challenge_id,
                realm=realm,
                required=bound_memo_required,
            )
        sender = self._transaction_payer(payload.signature, source, request.methodDetails.chainId)

        client = await self._get_client()

        raw_tx = payload.signature

        # Simulation payload for the locally co-signed tx, if we sponsor it.
        simulate_payload: list[_SimulationRequest] | None = None
        # Outcome marker for a locally sponsored submission, keyed on the
        # client-signed envelope so it is stable across retries of a credential.
        broadcast_key: str | None = None
        reconciling = False
        legacy_record = False
        sponsored_fee: int | None = None
        sponsor: str | None = None
        reservation: _sponsor_budget.Reservation | None = None
        budget_store: AtomicStore | None = None
        # Set when the reservation is one an earlier broadcast of this transaction left pending.
        resumed = False
        client_store_key: str | None = None
        recovery_expires_at = (
            datetime.fromisoformat(expires.replace("Z", "+00:00")).timestamp()
            if expires is not None
            else None
        )

        if request.methodDetails.feePayer:
            if self.fee_payer is not None:
                # Gas is paid in a supported fee token, not the charge currency:
                # Tempo only accepts fee tokens with Fee AMM liquidity.
                from mpp.methods.tempo.fee_payer_envelope import decode_fee_payer_envelope

                try:
                    fields, _, _, key_authorization = decode_fee_payer_envelope(
                        bytes.fromhex(raw_tx.removeprefix("0x"))
                    )
                except ValueError as error:
                    raise VerificationError(str(error)) from error
                max_fee = int.from_bytes(fields[2], "big") * int.from_bytes(fields[3], "big")
                # The fee token must cover the gas of the sponsored preflight,
                # clamped to the sponsor policy exactly as the preflight is.
                required_balance = fee_budget(
                    _fee_payer.sponsored_preflight_gas(
                        int.from_bytes(fields[3], "big"),
                        int.from_bytes(fields[2], "big"),
                        get_policy(
                            int.from_bytes(fields[0], "big"),
                            has_key_authorization=key_authorization is not None,
                        ),
                    ),
                    int.from_bytes(fields[2], "big"),
                )
                sponsored_fee = max_fee
                sponsor = self.fee_payer.address
                prior_transaction: Any = None
                if self._store is not None:
                    client_hash = _raw_transaction_hash(raw_tx).lower()
                    broadcast_key = f"mpp:charge-broadcast:{client_hash}"
                    client_store_key = client_hash
                    if await self._is_claimed(TEMPO_CHARGE_CLIENT, client_hash, owner=challenge_id):
                        raise CredentialReplayedError("Transaction hash already used")
                    prior_transaction = await self._store.get(broadcast_key)
                if isinstance(prior_transaction, bytes):
                    try:
                        prior_transaction = prior_transaction.decode("utf-8")
                    except UnicodeDecodeError as error:
                        raise InternalPaymentError() from error
                if prior_transaction is not None:
                    if isinstance(prior_transaction, str) and re.fullmatch(
                        r"0x[0-9a-fA-F]{40}", prior_transaction
                    ):
                        # Legacy records omit the sponsor signature. Recreate a
                        # candidate for receipt lookup only, never for resubmission
                        # or a conclusion that the original payment did not land.
                        raw_tx, _ = self._cosign_as_fee_payer(
                            raw_tx,
                            prior_transaction,
                            request=request,
                            require_remaining_validity=False,
                            allow_expired=True,
                        )
                        legacy_record = True
                    elif isinstance(prior_transaction, str) and prior_transaction.startswith(
                        "0x76"
                    ):
                        raw_tx = prior_transaction
                    else:
                        raise InternalPaymentError() from RuntimeError(
                            "Recovery record lacks the original signed transaction"
                        )
                    reconciling = True
                else:
                    fee_token = await self._resolve_fee_token(client, request, required_balance)
                    # Apply the floor after reserving the hash so a settled
                    # replay receives the terminal replay error even near expiry.
                    try:
                        with _payment_stage.run("prepareSponsoredTransaction"):
                            raw_tx, simulate_payload = self._cosign_as_fee_payer(
                                raw_tx,
                                fee_token,
                                request=request,
                                require_remaining_validity=False,
                            )
                    except VerificationError as error:
                        if (
                            self._store is not None
                            and broadcast_key is not None
                            and (
                                await self._store.get(broadcast_key) is not None
                                or (
                                    recovery_expires_at is not None
                                    and recovery_expires_at <= time.time()
                                )
                            )
                        ):
                            raise InternalPaymentError() from error
                        raise

            elif self.remote_fee_payer is not None:
                prior_hosted: Any = None
                if self._store is not None:
                    client_hash = _raw_transaction_hash(raw_tx).lower()
                    broadcast_key = f"mpp:charge-broadcast:{client_hash}"
                    client_store_key = client_hash
                    if await self._is_claimed(TEMPO_CHARGE_CLIENT, client_hash, owner=challenge_id):
                        raise CredentialReplayedError("Transaction hash already used")
                    prior_hosted = await self._store.get(broadcast_key)
                if isinstance(prior_hosted, bytes):
                    try:
                        prior_hosted = prior_hosted.decode("utf-8")
                    except UnicodeDecodeError as error:
                        raise InternalPaymentError() from error
                if prior_hosted is not None:
                    # A submission whose outcome was lost: reconcile the exact
                    # transaction the sponsor signed, never ask it to sign again
                    # (it could choose another fee token and pay twice).
                    if not (isinstance(prior_hosted, str) and prior_hosted.startswith("0x76")):
                        raise InternalPaymentError() from RuntimeError(
                            "Recovery record lacks the original signed transaction"
                        )
                    raw_tx = prior_hosted
                    reconciling = True
                else:
                    with _payment_stage.run("fillHostedFeePayerTransaction"):
                        (
                            raw_tx,
                            simulate_payload,
                            sponsor,
                            sponsored_fee,
                        ) = await self._fill_hosted_fee_payer(client, raw_tx, request)
            else:
                raise InternalPaymentError() from RuntimeError(
                    "No fee payer configured: pass fee_payer to tempo.charge()"
                )

            # Fee payer signing must not change who the transaction debits.
            if sender is not None and _transaction_sender(raw_tx) != sender:
                raise VerificationError("Fee payer transaction sender does not match the sender.")

        # Nodes normalize accepted signature encodings before deriving transaction
        # hashes. Broadcast the same canonical envelope so replay keys match the node.
        raw_tx = _canonical_raw_transaction(raw_tx)

        rpc_url = self._get_rpc_url()

        reserved_tx_hash: str | None = None
        store_keys: list[tuple[str, str]] = []
        # Owns this credential's replay claims, so a failed attempt releases only its own. It is
        # the challenge's ID, the same on a retry, so a claim left unknown (see below) can be
        # resumed by the retry of that credential and by nothing else.
        replay_owner = challenge_id
        replay_ledger = self._replay_ledger()
        if replay_ledger is not None:
            reserved_tx_hash = _raw_transaction_hash(raw_tx)
            keys = [(TEMPO_CHARGE, reserved_tx_hash.lower())]
            if client_store_key is not None:
                keys.insert(0, (TEMPO_CHARGE_CLIENT, client_store_key))
            claim_until = (
                _replay_expires_ms(expires) if replay_expires_ms is None else replay_expires_ms
            )
            # A co-signed transaction stays includable until its ``valid_before``, which can be
            # later than the challenge expiry: keep its claims until then.
            tx_valid_before = _transaction_valid_before(raw_tx)
            if tx_valid_before is not None:
                claim_until = max(claim_until, (tx_valid_before + VALID_BEFORE_GRACE) * 1000)
            try:
                for namespace, key in keys:
                    with _payment_stage.run("tryClaim"):
                        claimed = await replay_ledger.claim(
                            namespace, key, replay_owner, claim_until
                        )
                    if claimed == "already":
                        if expires is not None and claim_until <= time.time() * 1000:
                            raise PaymentExpiredError(expires)
                        if namespace == TEMPO_CHARGE_CLIENT:
                            raise CredentialReplayedError("Transaction hash already used")
                        raise await self._transaction_replay_error(
                            client, reserved_tx_hash, challenge_id
                        )
                    store_keys.append((namespace, key))
            except (Exception, asyncio.CancelledError) as error:
                for namespace, key in store_keys:
                    await replay_ledger.release(namespace, key, replay_owner)
                if isinstance(
                    error, (VerificationError, PaymentExpiredError, asyncio.CancelledError)
                ):
                    raise
                raise InternalPaymentError() from error

        broadcast_attempted = False
        # Set when the node already held the transaction from someone else, so a failed
        # settlement is not remembered as this server's own broadcast.
        duplicate_elsewhere = False
        # Set when the node definitively rejected this attempt's send, so this server has no
        # evidence it sent the transaction (mppx).
        send_rejected = False
        # Whether an earlier attempt left this server's broadcast record for this transaction
        # and challenge, read before this attempt writes its own. A reconciled retry resends
        # this server's own submission.
        had_own_record = reconciling
        # The hash of this attempt's broadcast record, once it may have been written.
        own_record_hash: str | None = None
        # True while a submitted transaction may still be included. The broadcast
        # marker is then kept: unlike the replay reservation it survives the
        # failure, so a retry of a locally sponsored submission whose outcome is
        # unknown is reconciled instead of refused as unpaid. Definitive
        # rejections and unsponsored submissions retain nothing.
        outcome_unknown = False
        # The broadcast error receipt recovery raises again when no receipt appeared, with the
        # hash of the transaction it polled for.
        unknown_broadcast: tuple[Exception, str] | None = None
        # True when this attempt created the broadcast marker, so a definitive
        # outcome removes it again.
        marker_created = False
        verified = False
        admission_store: AtomicStore | None = None
        challenge_claim: _sponsored_admission.Claim | None = None
        payer_claim: _sponsored_admission.Claim | None = None
        admitting = False
        challenge_excluded = False

        async def cleanup_admission() -> None:
            nonlocal challenge_claim, payer_claim
            if admission_store is None:
                return
            try:
                if payer_claim is not None and (
                    verified or (not outcome_unknown and not reconciling)
                ):
                    await _sponsored_admission.release(admission_store, payer_claim)
                if challenge_claim is not None:
                    await _sponsored_admission.release(
                        admission_store,
                        challenge_claim,
                        retain=(broadcast_attempted or reconciling or verified)
                        and not challenge_excluded,
                        reset_retained=challenge_excluded,
                    )
            except Exception:
                logger.exception("Sponsored admission cleanup failed")
            finally:
                challenge_claim = payer_claim = None

        try:
            if not reconciling:
                # A transaction already included onchain may have been counted by another
                # server or an earlier settlement, which an empty store can't rule out: it
                # settles only as this server's own earlier broadcast for this challenge (mppx).
                # Only a receipt that is not found allows a broadcast; a failed lookup or
                # record read aborts before any sponsor admission, reservation or send. A
                # reconciled retry already holds this server's record of its submission.
                included_hash = reserved_tx_hash or _raw_transaction_hash(raw_tx)
                included = await self._get_transaction_receipt(client, included_hash)
                if included is not None:
                    receipt_hash = included.get("transactionHash")
                    if (
                        not isinstance(receipt_hash, str)
                        or receipt_hash.lower() != included_hash.lower()
                    ):
                        raise VerificationError(
                            "Receipt transaction hash does not match the signed transaction"
                        )
                    # A reverted transaction can never settle, whoever broadcast it.
                    if included.get("status") != "0x1":
                        raise _TransactionReverted(
                            "Payment verification failed: transaction reverted.",
                            details={"revertedTransaction": included_hash},
                        )
                    if not await self._is_own_broadcast(included_hash, challenge_id, strict=True):
                        raise CredentialReplayedError(
                            "Transaction was already included onchain before this server "
                            "broadcast it"
                        )
                    # The transaction moved funds, so a receipt that doesn't match this
                    # Challenge must not invite a new payment.
                    try:
                        receipt = self._verify_recovered_receipt(
                            included,
                            included_hash,
                            request,
                            challenge_id=challenge_id,
                            realm=realm,
                            bound_memo_required=bound_memo_required,
                        )
                    except VerificationError as error:
                        raise InternalPaymentError() from error
                    verified = True
                    # Settled from its receipt: its record is removed as on any settlement (mppx).
                    own_record_hash = included_hash
                    return receipt
            if request.methodDetails.feePayer and self.fee_payer is not None:
                # Admission serializes a payer's sponsored charges on the shared store.
                configured_admission_store = (
                    self._sponsor_budget.store if self._sponsor_budget is not None else None
                ) or self._store
                if not isinstance(configured_admission_store, AtomicStore):
                    raise InternalPaymentError() from TypeError(
                        "Sponsored admission requires an atomic store"
                    )
                admission_store = configured_admission_store
                valid_before = _transaction_valid_before(raw_tx)
                if sender is None or valid_before is None:
                    raise InternalPaymentError() from ValueError(
                        "Sponsored transaction lacks payer or expiry"
                    )
                transaction_hash = _raw_transaction_hash(payload.signature)
                claim_expiry = (
                    max(recovery_expires_at, valid_before + VALID_BEFORE_GRACE)
                    if recovery_expires_at is not None
                    else None
                )
                admitting = True
                if not reconciling:
                    await _sponsored_admission.ensure_atomic_store(admission_store)
                challenge_claim = await _sponsored_admission.claim_challenge(
                    admission_store,
                    realm=realm,
                    chain_id=request.methodDetails.chainId,
                    challenge_id=challenge_id,
                    transaction_hash=transaction_hash,
                    payer=sender,
                    currency=request.currency,
                    amount=request.amount,
                    expires_at=claim_expiry,
                )

                async def payer_settled(tx_hash: str, expiry: float) -> bool:
                    receipt = await self._get_transaction_receipt(client, tx_hash)
                    if (
                        receipt is not None
                        and receipt.get("transactionHash", "").lower() == tx_hash.lower()
                        and receipt.get("status") in ("0x0", "0x1")
                    ):
                        return True
                    return await self._confirm_not_included(
                        client, tx_hash, int(expiry - VALID_BEFORE_GRACE)
                    )

                payer_claim = await _sponsored_admission.claim_payer(
                    admission_store,
                    chain_id=request.methodDetails.chainId,
                    payer=sender,
                    currency=request.currency,
                    transaction_hash=transaction_hash,
                    expires_at=valid_before + VALID_BEFORE_GRACE,
                    reconciling=reconciling,
                    wait_until=min(time.time() + 5, valid_before),
                    receipt_hash=_raw_transaction_hash(raw_tx),
                    is_settled=payer_settled,
                )
            admitting = False
            if reconciling:
                # The same credential sent again after an unknown outcome takes over the
                # reservation its earlier broadcast left pending, so settling releases it (mppx).
                budget_store, reservation = await self._resume_sponsor_budget(
                    raw_tx, request, sponsor
                )
                resumed = reservation is not None
                prior = await self._check_sponsored_validity(
                    client,
                    raw_tx,
                    broadcast_key,
                    request,
                    challenge_id,
                    realm,
                    reconcile=True,
                    legacy_record=legacy_record,
                    bound_memo_required=bound_memo_required,
                )
                if prior is not None:
                    verified = True
                    await self._clear_broadcast_marker(broadcast_key)
                    return prior
            # Locally sponsored transactions must pass simulation before broadcast.
            if simulate_payload is not None:
                prior = await self._check_sponsored_validity(
                    client, raw_tx, broadcast_key, request, challenge_id, realm
                )
                if prior is not None:
                    verified = True
                    return prior
                # Simulate before reserving, like mppx, so a transaction that
                # reverts (such as one from an unfunded key) never holds sponsor
                # budget that honest charges wait on. The final bytes are prepared
                # beside the final simulation; nothing is broadcast before both pass.
                with _payment_stage.run("preflightSponsorship"):
                    await self._simulate_and_prepare(client, simulate_payload, rpc_url, raw_tx)
                prior = await self._check_sponsored_validity(
                    client, raw_tx, broadcast_key, request, challenge_id, realm
                )
                if prior is not None:
                    verified = True
                    return prior
                budget_store, reservation = await self._reserve_sponsor_budget(
                    client, raw_tx, sponsored_fee, request, recovery_expires_at, sponsor
                )
                # Chain state can change while waiting for budget: re-simulate so
                # the sponsor doesn't pay gas for a transaction that now reverts.
                if reservation is not None and reservation.waited:
                    with _payment_stage.run("preflightSponsorship"):
                        await self._simulate_before_broadcast(client, simulate_payload, rpc_url)
                # The store reservation and budget wait can take a while:
                # recheck the sponsored window right before submission.
                prior = await self._check_sponsored_validity(
                    client, raw_tx, broadcast_key, request, challenge_id, realm
                )
                if prior is not None:
                    verified = True
                    return prior
            elif self._prepare_broadcast is not None:
                # Nothing is simulated before this broadcast, so the bytes are prepared alone.
                try:
                    await self._prepare_broadcast(raw_tx)
                except Exception as error:
                    if reconciling:
                        # The earlier submission may still land: never invite a new payment.
                        raise InternalPaymentError() from error
                    raise
                if reconciling:
                    # Preparing can take a while: reconcile again so the stored envelope is
                    # resent only while it still clears the validity floor.
                    prior = await self._check_sponsored_validity(
                        client,
                        raw_tx,
                        broadcast_key,
                        request,
                        challenge_id,
                        realm,
                        reconcile=True,
                        legacy_record=legacy_record,
                        bound_memo_required=bound_memo_required,
                    )
                    if prior is not None:
                        verified = True
                        await self._clear_broadcast_marker(broadcast_key)
                        return prior

            if self._store is not None and broadcast_key is not None and not reconciling:
                # Persist the marker before sending, and fail closed: a submission
                # whose outcome could be lost must not be broadcast at all.
                try:
                    marker = raw_tx
                    marker_created = await _require_atomic(self._store, "tempo.charge").update(
                        broadcast_key,
                        lambda current: (
                            Change.noop(False) if current is not None else Change.set(marker, True)
                        ),
                    )
                    if marker_created and recovery_expires_at is not None:
                        valid_before = _transaction_valid_before(raw_tx)
                        marker_expires_at = max(
                            recovery_expires_at,
                            valid_before + VALID_BEFORE_GRACE
                            if valid_before is not None
                            else recovery_expires_at,
                        )
                        # An update can't set an expiry, so give the marker its own now: no
                        # other submission writes it while this one owns it.
                        ttl_ms = (marker_expires_at - time.time()) * 1000
                        if ttl_ms > 0:
                            await self._store.put(broadcast_key, marker, ttl_ms=ttl_ms)
                except Exception as err:
                    raise InternalPaymentError() from err
                if not marker_created:
                    raise InternalPaymentError() from RuntimeError(
                        "Another submission owns this credential's recovery record"
                    )
            # Authorize before the irreversible send: a challenge that expired
            # during sponsorship or simulation must not be settled.
            if expires is not None and _challenge_expired(expires):
                if reconciling:
                    raise InternalPaymentError() from RuntimeError(
                        "Earlier submission of this transaction has an unknown outcome"
                    )
                raise PaymentExpiredError(expires)
            if (
                reservation is not None
                and budget_store is not None
                and not await _sponsor_budget.transition(budget_store, reservation, "broadcasting")
            ):
                raise VerificationError(
                    "Sponsor budget reservation ownership was lost before broadcast"
                )
            # Remember this server's broadcast for this challenge before sending it, so a retry
            # after an unknown outcome that finds the transaction included settles it as this
            # server's own (mppx keeps the same record). A node already holding the transaction
            # holds someone else's submission only if no earlier attempt left this record, so it
            # is read first. A record that can't be written aborts the payment with nothing sent.
            final_hash = reserved_tx_hash or _raw_transaction_hash(raw_tx)
            if not had_own_record:
                # A failed read aborts with nothing sent, so this attempt never mistakes an
                # earlier attempt's record for its own and removes it.
                had_own_record = await self._is_own_broadcast(final_hash, challenge_id, strict=True)
            if self._store is not None:
                own_record_hash = final_hash
                try:
                    await self._record_own_broadcast(
                        final_hash,
                        challenge_id,
                        expires=expires,
                        valid_before=_transaction_valid_before(raw_tx),
                    )
                except Exception as error:
                    raise InternalPaymentError() from error
            # The send and any receipt recovery share one confirmation deadline, which starts
            # once the store writes are done. The send may use at most two thirds of it,
            # leaving the rest for receipt recovery.
            deadline = time.monotonic() + self._confirmation_timeout
            send_timeout_ms = round(self._confirmation_timeout * 1000) * 2 // 3
            send_timeout = send_timeout_ms / 1000
            broadcast_attempted = True
            outcome_unknown = True
            try:
                with _payment_stage.run("sendRawTransaction"):
                    response = await asyncio.wait_for(
                        _post(
                            rpc_url,
                            {
                                "jsonrpc": "2.0",
                                "method": "eth_sendRawTransactionSync",
                                "params": [raw_tx, send_timeout_ms],
                                "id": 1,
                            },
                            client,
                        ),
                        send_timeout,
                    )
                    _raise_for_status(response)
                    result = response.json()
            except Exception as error:
                send_error = error
                if isinstance(error, TimeoutError):
                    # The local deadline cut the send off before it settled.
                    send_error = _payment_stage.tag(
                        TimeoutError(f"Transaction submission timed out after {send_timeout:g}s"),
                        "sendRawTransaction",
                    )
                if not _is_ambiguous_broadcast_error(send_error, resubmitted=reconciling):
                    outcome_unknown = False
                    send_rejected = True
                    raise
                duplicate_elsewhere = not had_own_record and _is_duplicate_broadcast_error(
                    send_error
                )
                unknown_broadcast = (
                    send_error,
                    reserved_tx_hash or _raw_transaction_hash(raw_tx),
                )
                receipt = await self._recover_broadcast_receipt(
                    client,
                    raw_tx,
                    reserved_tx_hash or _raw_transaction_hash(raw_tx),
                    request,
                    challenge_id=challenge_id,
                    realm=realm,
                    deadline=deadline,
                    error=send_error,
                    bound_memo_required=bound_memo_required,
                )
                verified = True
                await self._clear_broadcast_marker(broadcast_key)
                return receipt

            if "error" in result:
                rpc_error = _payment_stage.tag(
                    VerificationError(f"Transaction submission failed: {_rpc_error_msg(result)}"),
                    "sendRawTransaction",
                )
                if not _is_ambiguous_broadcast_error(result, resubmitted=reconciling):
                    outcome_unknown = False
                    send_rejected = True
                    # The node answered, so it may have included the transaction
                    # before its reply failed: look for a receipt once.
                    receipt = await self._lookup_broadcast_receipt(
                        client,
                        reserved_tx_hash or _raw_transaction_hash(raw_tx),
                        request,
                        challenge_id=challenge_id,
                        realm=realm,
                        deadline=deadline,
                        error=rpc_error,
                        bound_memo_required=bound_memo_required,
                    )
                    verified = True
                    await self._clear_broadcast_marker(broadcast_key)
                    return receipt
                duplicate_elsewhere = not had_own_record and _is_duplicate_broadcast_error(result)
                unknown_broadcast = (rpc_error, reserved_tx_hash or _raw_transaction_hash(raw_tx))
                receipt = await self._recover_broadcast_receipt(
                    client,
                    raw_tx,
                    reserved_tx_hash or _raw_transaction_hash(raw_tx),
                    request,
                    challenge_id=challenge_id,
                    realm=realm,
                    deadline=deadline,
                    error=rpc_error,
                    bound_memo_required=bound_memo_required,
                )
                verified = True
                await self._clear_broadcast_marker(broadcast_key)
                return receipt

            receipt_data = result.get("result")
            if not receipt_data:
                raise VerificationError("No transaction receipt returned")
            # The transaction was included: its outcome is known.
            outcome_unknown = False
            if not is_dict(receipt_data):
                raise VerificationError("Invalid transaction receipt")
            _assert_not_reverted(receipt_data, reserved_tx_hash or _raw_transaction_hash(raw_tx))

            self._verify_receipt_transfers(
                receipt_data,
                request,
                challenge_id=challenge_id,
                realm=realm,
                bound_memo_required=bound_memo_required,
            )

            receipt_tx_hash = receipt_data.get("transactionHash")
            if not receipt_tx_hash:
                raise VerificationError("No transaction hash returned")
            if not isinstance(receipt_tx_hash, str):
                raise VerificationError("Invalid transaction hash returned")

            if reserved_tx_hash is not None and receipt_tx_hash.lower() != reserved_tx_hash.lower():
                raise VerificationError(
                    "Receipt transaction hash does not match submitted transaction"
                )

            verified = True
            await self._clear_broadcast_marker(broadcast_key)
            return Receipt.success(receipt_tx_hash)
        except (Exception, asyncio.CancelledError) as err:
            if isinstance(err, (_TransactionReverted, _TransactionNotIncluded)):
                outcome_unknown = reconciling = False
                # A reverted or excluded transaction moved no funds: release the
                # challenge so the retry its 402 invites can bind a new transaction.
                # A confirmed revert of this attempt's own broadcast is reported as a
                # verification failure, so it releases the challenge too.
                challenge_excluded = not broadcast_attempted or _is_reverted_broadcast(err)
            # Remove admission ownership before reopening transaction replay claims.
            # A same-envelope retry must not adopt a binding we later delete.
            await cleanup_admission()
            # This attempt's broadcast record stays while a transaction it sent may still land,
            # so a retry that finds it included recovers it as this server's own (mppx). The
            # record expires on its own. It is removed only when this attempt created it and sent
            # nothing, had its send rejected, or found the node already holding someone else's
            # submission; a record an earlier attempt left is never removed here. It is removed
            # before the claims are released, so it never removes the record of a retry that
            # takes a released claim.
            if (
                own_record_hash is not None
                and not verified
                and not had_own_record
                and (not broadcast_attempted or send_rejected or duplicate_elsewhere)
            ):
                await self._remove_own_broadcast(own_record_hash)
            # Only successful verification consumes a payment. Failed or cancelled
            # attempts must let retries acquire the reservation and verify again.
            if not verified and self._store is not None:
                if marker_created and not outcome_unknown:
                    await self._clear_broadcast_marker(broadcast_key)
                if replay_ledger is not None:
                    # A verification failure other than the ambiguous send itself (such as a
                    # receipt for another transaction) is final; anything else may have landed.
                    keep_unknown = outcome_unknown and (
                        not isinstance(err, VerificationError)
                        or (unknown_broadcast is not None and err is unknown_broadcast[0])
                    )
                    for namespace, key in store_keys:
                        if keep_unknown:
                            # The transaction may still land: keep its claims, so no other
                            # Credential can redeem it, until this one's retry resolves them.
                            await replay_ledger.mark_unknown(namespace, key, replay_owner)
                        else:
                            await replay_ledger.release(namespace, key, replay_owner)
            # Expiry may have removed an earlier attempt's recovery record
            # while this request was signing or simulating. Absence no longer
            # proves that asking for a new payment is safe.
            if (
                broadcast_key is not None
                and recovery_expires_at is not None
                and recovery_expires_at <= time.time()
                and isinstance(err, VerificationError)
                and not _is_reverted_broadcast(err)
            ):
                raise InternalPaymentError() from err
            # No receipt appeared for a broadcast whose outcome is unknown: the transaction
            # may still be included, so only this credential may be sent again (mppx).
            if (
                broadcast_attempted
                and outcome_unknown
                and unknown_broadcast is not None
                and err is unknown_broadcast[0]
            ):
                raise _BroadcastOutcomeUnknownError(unknown_broadcast[1]) from err
            # Once broadcast, the transaction may have landed: never report a
            # retryable verification failure that would invite a second payment.
            # A reverted receipt for the signed hash is final: that transaction can never
            # settle, so it is reported as such (mppx).
            if (
                broadcast_attempted
                and isinstance(err, Exception)
                and not isinstance(err, (CredentialReplayedError, InternalPaymentError))
                and not _is_reverted_broadcast(err)
            ):
                raise InternalPaymentError() from err
            if (
                admitting
                and isinstance(err, Exception)
                and not isinstance(err, (VerificationError, InternalPaymentError))
            ):
                raise InternalPaymentError() from err
            raise
        finally:
            await cleanup_admission()
            if verified and own_record_hash is not None:
                # The transfer has settled, so its record is no longer needed (mppx).
                await self._remove_own_broadcast(own_record_hash)
            if reservation is not None and budget_store is not None:
                try:
                    # A transaction that may still land keeps its fee reserved
                    # until a receipt is observed or it expires. So does the earlier
                    # broadcast of a resumed reservation that reconciliation neither
                    # settled nor proved excluded before broadcasting it again.
                    if not verified and (
                        outcome_unknown or (resumed and reconciling and not broadcast_attempted)
                    ):
                        await _sponsor_budget.transition(budget_store, reservation, "pending")
                    else:
                        await _sponsor_budget.release(budget_store, reservation)
                except Exception:
                    # The reservation expires on its own; the settlement outcome wins.
                    logger.exception("Sponsor budget cleanup failed")

    def _sponsor_budget_store(self) -> AtomicStore | None:
        """Return the store holding the fee payer's in-flight budget, if enforced."""
        budget = self._sponsor_budget
        if budget is None or (self.fee_payer is None and self.remote_fee_payer is None):
            return None
        if budget.store is not None:
            return budget.store
        if self._sponsor_budget_shared and isinstance(self._store, AtomicStore):
            return self._store
        if self._sponsor_budget_shared:
            self._sponsor_budget_shared = False
            logger.warning(
                "tempo.charge's store has no update, so the sponsor budget is "
                "scoped to this process. Pass SponsorBudget(store=...) with a shared store."
            )
        return _sponsor_budget.process_store()

    async def _resume_sponsor_budget(
        self, raw_tx: str, request: ChargeRequest, sponsor: str | None
    ) -> tuple[AtomicStore | None, _sponsor_budget.Reservation | None]:
        """Take over the pending reservation of ``raw_tx`` an earlier attempt left after an
        unknown outcome, when the sponsor budget is enforced and the sponsor is known."""
        store = self._sponsor_budget_store()
        if self._sponsor_budget is None or store is None or sponsor is None:
            return None, None
        try:
            reservation = await _sponsor_budget._resume(  # pyright: ignore[reportPrivateUsage]
                store,
                chain_id=request.methodDetails.chainId,
                sponsor=sponsor,
                transaction_hash=_raw_transaction_hash(raw_tx),
            )
        except NotImplementedError:
            # A store without compare-and-set holds no reservation (the budget fell back to a
            # process-scoped one), so there is nothing to take over.
            return None, None
        return (store, reservation) if reservation is not None else (None, None)

    async def _reserve_sponsor_budget(
        self,
        client: Any,
        raw_tx: str,
        fee: int | None,
        request: ChargeRequest,
        challenge_expires_at: float | None,
        sponsor: str | None,
    ) -> tuple[AtomicStore | None, _sponsor_budget.Reservation | None]:
        """Reserve a sponsored transaction's fee against ``sponsor`` before it is broadcast.

        A hosted fee payer's budget is keyed by the sponsor address recovered
        from its signature, as mppx does.
        """
        budget = self._sponsor_budget
        store = self._sponsor_budget_store()
        valid_before = _transaction_valid_before(raw_tx)
        if (
            budget is None
            or store is None
            or sponsor is None
            or fee is None
            or valid_before is None
        ):
            return None, None
        # The transaction can still be included for a short grace after
        # valid_before, so it stays reserved until then.
        expires_at = int((valid_before + VALID_BEFORE_GRACE) * 1000)
        # Stop waiting once the transaction falls below the sponsored validity
        # floor (it could not be broadcast anyway), or before the client gives
        # up on its paid retry: the confirmation wait still follows.
        max_wait = max(1.0, DEFAULT_PAID_RETRY_TIMEOUT - self._confirmation_timeout)
        wait_until = min(
            (valid_before - MIN_REMAINING_VALIDITY_SECONDS) * 1000,
            math.ceil((time.time() + max_wait) * 1000),
        )
        if challenge_expires_at is not None:
            # Round up, so a wait that runs out has the challenge expired too.
            wait_until = min(wait_until, math.ceil(challenge_expires_at * 1000))

        async def is_settled(tx_hash: str) -> bool:
            return await self._get_transaction_receipt(client, tx_hash) is not None

        while True:
            try:
                reservation = await _sponsor_budget.reserve(
                    store,
                    budget,
                    chain_id=request.methodDetails.chainId,
                    sponsor=sponsor,
                    transaction_hash=_raw_transaction_hash(raw_tx),
                    fee=fee,
                    expires_at=expires_at,
                    wait_until=wait_until,
                    is_settled=is_settled,
                )
                return store, reservation
            except NotImplementedError:
                # A replay store without usable compare-and-set (such as Redis
                # denying EVAL) keeps working with a process-scoped budget.
                if budget.store is not None or not self._sponsor_budget_shared:
                    raise
                self._sponsor_budget_shared = False
                logger.warning(
                    "tempo.charge's store has no update, so the sponsor budget "
                    "is scoped to this process. Pass SponsorBudget(store=...) with a "
                    "shared store that supports it."
                )
                store = _sponsor_budget.process_store()

    async def _check_sponsored_validity(
        self,
        client: Any,
        raw_tx: str,
        broadcast_key: str | None,
        request: ChargeRequest,
        challenge_id: str,
        realm: str,
        *,
        reconcile: bool = False,
        legacy_record: bool = False,
        bound_memo_required: bool = True,
    ) -> Receipt | None:
        """Apply the sponsored validity floor before a first submission.

        If this server already submitted the transaction (an earlier attempt
        whose outcome was unknown), the floor does not apply: the existing
        transaction is reconciled instead. Returns its receipt if it settled,
        and raises ``InternalPaymentError`` while its outcome is unknown, so the
        caller is never asked to pay again for a payment that may still land.
        """
        valid_before = _transaction_valid_before(raw_tx)
        if valid_before is None:
            if reconcile:
                raise InternalPaymentError() from RuntimeError("Recovery transaction has no expiry")
            return None
        if not reconcile:
            try:
                _assert_remaining_validity(valid_before)
            except VerificationError as error:
                if (
                    self._store is not None
                    and broadcast_key is not None
                    and (await self._store.get(broadcast_key) is not None)
                ):
                    raise InternalPaymentError() from error
                raise
            return None
        tx_hash = _raw_transaction_hash(raw_tx)
        receipt_data = await self._get_transaction_receipt(client, tx_hash)
        if receipt_data is None:
            if (
                not legacy_record
                and valid_before >= math.ceil(time.time()) + MIN_REMAINING_VALIDITY_SECONDS
            ):
                # Re-send only the exact previously simulated, signed envelope.
                # This cannot authorize a second transaction or a new gas budget.
                return None
            if (
                not legacy_record
                and valid_before + VALID_BEFORE_GRACE < time.time()
                and (await self._confirm_not_included(client, tx_hash, valid_before))
            ):
                # Chain time is past its inclusion window with no receipt: it
                # never landed.
                await self._clear_broadcast_marker(broadcast_key)
                raise _TransactionNotIncluded(
                    "Fee payer envelope expired: valid_before "
                    f"({valid_before}) is not in the future"
                )
            raise InternalPaymentError() from RuntimeError(
                "Earlier submission of this transaction has an unknown outcome"
            )
        receipt_tx_hash = receipt_data.get("transactionHash")
        if not isinstance(receipt_tx_hash, str) or receipt_tx_hash.lower() != tx_hash.lower():
            raise VerificationError("Receipt transaction hash does not match submitted transaction")
        _assert_not_reverted(receipt_data, tx_hash)
        self._verify_receipt_transfers(
            receipt_data,
            request,
            challenge_id=challenge_id,
            realm=realm,
            bound_memo_required=bound_memo_required,
        )
        return Receipt.success(tx_hash)

    async def _confirm_not_included(self, client: Any, tx_hash: str, valid_before: int) -> bool:
        """Return whether chain time shows ``tx_hash`` can no longer be included.

        A missing receipt and the local clock alone do not prove that: the
        latest block must be at or past ``valid_before``, and a receipt lookup
        made after reading that block must still find nothing.
        """
        try:
            block = await _rpc_call(
                self._get_rpc_url(), "eth_getBlockByNumber", ["latest", False], client=client
            )
            block_timestamp = int(block["timestamp"], 16)
        except Exception as err:
            raise InternalPaymentError() from err
        if block_timestamp < valid_before:
            return False
        return await self._get_transaction_receipt(client, tx_hash) is None

    @staticmethod
    def _own_broadcast_store_key(tx_hash: str) -> str:
        return f"mpp:charge:broadcast:{tx_hash.lower()}"

    async def _is_own_broadcast(
        self, tx_hash: str, challenge_id: str, *, strict: bool = False
    ) -> bool:
        """Whether this server broadcast ``tx_hash`` for ``challenge_id`` on an earlier attempt
        (mppx ``isOwnBroadcast``).

        With ``strict``, a failed read raises ``InternalPaymentError`` rather than counting as
        no record.
        """
        if self._store is None:
            return False
        try:
            record: Any = await self._store.get(self._own_broadcast_store_key(tx_hash))
        except Exception as error:
            if strict:
                raise InternalPaymentError() from error
            return False
        if isinstance(record, bytes):
            record = record.decode("utf-8", errors="replace")
        if isinstance(record, str):
            try:
                record = json.loads(record)
            except ValueError:
                return False
        if not is_dict(record):
            return False
        expires = record.get("expires")
        return (
            record.get("type") == _OWN_BROADCAST_TYPE
            and record.get("challengeId") == challenge_id
            and isinstance(expires, (int, float))
            and not isinstance(expires, bool)
            and expires > time.time() * 1000
        )

    async def _record_own_broadcast(
        self,
        tx_hash: str,
        challenge_id: str,
        *,
        expires: str | None,
        valid_before: int | None,
    ) -> None:
        """Record that this server broadcasts ``tx_hash`` for ``challenge_id`` (mppx's broadcast
        record), until its challenge expires or its transaction can no longer be included, plus
        a minute. It is written before the send, so a store failure raises."""
        if self._store is None:
            return
        challenge_expires_ms = (
            datetime.fromisoformat(expires.replace("Z", "+00:00")).timestamp() * 1000
            if expires is not None
            else time.time() * 1000 + 3_600_000
        )
        record_expires_ms = int(max(challenge_expires_ms, (valid_before or 0) * 1000) + 60_000)
        ttl_ms = record_expires_ms - time.time() * 1000
        if ttl_ms <= 0:
            return
        # Keys in mppx's order, as JSON text like the other records this server keeps.
        record = json.dumps(
            {
                "challengeId": challenge_id,
                "expires": record_expires_ms,
                "type": _OWN_BROADCAST_TYPE,
            },
            separators=(",", ":"),
        )
        await self._store.put(self._own_broadcast_store_key(tx_hash), record, ttl_ms=ttl_ms)

    async def _remove_own_broadcast(self, tx_hash: str) -> None:
        """Remove this server's broadcast record for ``tx_hash``. Best effort: it expires on its
        own, and the settlement outcome wins."""
        if self._store is not None:
            with contextlib.suppress(Exception):
                await self._store.delete(self._own_broadcast_store_key(tx_hash))

    async def _clear_broadcast_marker(self, broadcast_key: str | None) -> None:
        """Drop a broadcast outcome marker once its transaction has settled."""
        if self._store is not None and broadcast_key is not None:
            # Best effort: the payment is confirmed either way.
            with contextlib.suppress(Exception):
                await self._store.delete(broadcast_key)

    async def _resolve_fee_token(
        self, client: Any, request: ChargeRequest, required_balance: int | None = None
    ) -> str:
        """Choose the token a local fee payer pays gas in.

        Uses the configured ``fee_token``, else (as mppx's ``resolveFeeToken``) the
        first allowed fee token whose balance covers ``required_balance``, then the
        first it holds any of, then the fallback: pathUSD when the allowed tokens
        start with OUSD, else the first allowed token. A token known to be below
        the budget loses to the fallback when another balance could not be read.
        """
        fee_payer = self.fee_payer
        if fee_payer is None:
            raise InternalPaymentError() from RuntimeError("No fee payer account configured")
        allowed = self.allowed_fee_tokens or fee_tokens_for_chain(request.methodDetails.chainId)
        configured = self.fee_token
        if configured is not None:
            if configured.lower() not in {token.lower() for token in allowed}:
                raise InternalPaymentError() from RuntimeError(
                    "fee-sponsored transaction feeToken is not allowed"
                )
            return configured
        rpc_url = self._get_rpc_url()

        async def balance_of(token: str) -> int:
            return await _tip20_balance(rpc_url, token, fee_payer.address, client=client)

        token = await resolve_fee_token(allowed, balance_of, required_balance)
        assert token is not None  # allowed is never empty
        return token

    def _cosign_as_fee_payer(
        self,
        raw_tx: str,
        fee_token: str | None = None,
        request: ChargeRequest | None = None,
        *,
        require_remaining_validity: bool = True,
        allow_expired: bool = False,
    ) -> tuple[str, list[_SimulationRequest]]:
        """Co-sign a client-signed transaction as fee payer.

        Deserializes the client's 0x78 fee payer envelope, optionally validates
        the payment calls against ``request``, sets the fee token, and co-signs.
        Returns ``(raw_0x76_hex, simulate_payload)`` where ``simulate_payload``
        holds the ``eth_call`` requests for the co-signed tx (see
        :meth:`_build_simulate_payload`).

        With ``require_remaining_validity=False`` only an already expired
        ``valid_before`` is rejected here; the caller must enforce
        ``MIN_REMAINING_VALIDITY_SECONDS`` before broadcasting. With
        ``allow_expired=True`` as well, an expired one is not rejected either,
        so the caller can reconcile an earlier submission of it.
        """
        if self.fee_payer is None:
            raise InternalPaymentError() from RuntimeError("No fee payer account configured")

        def validate_calls(calls: tuple[Any, ...]) -> None:
            if request is not None:
                self._validate_calls(calls, request)

        _raw, cosigned, recovered_address = _fee_payer.cosign_fee_payer_envelope(
            raw_tx,
            fee_payer=self.fee_payer,
            policy=get_policy,
            fee_token=fee_token,
            validate_calls=validate_calls,
            require_remaining_validity=require_remaining_validity,
            allow_expired=allow_expired,
        )
        raw_cosigned = "0x" + cosigned.encode().hex()

        return raw_cosigned, self._build_simulate_payload(cosigned, recovered_address)

    def _build_simulate_payload(self, tx: Any, sender: str) -> list[_SimulationRequest]:
        """Build the ``eth_call`` requests that check a locally co-signed 0x76 tx.

        Like mppx's ``preflightSponsorship``, the calls are simulated twice:
        first from the sender at the broadcast gas limit with no fee fields, so
        the sender's fee balance is irrelevant and a gas limit too low for the
        mined transaction is refused, then as the final sponsored transaction
        with its concrete fee payer, fee token and fee payer signature. Tempo
        nodes recover the fee payer of an ``eth_call`` only from that signature
        and otherwise bill the sender, so the second request is built lazily:
        the fee payer signs its simulation-only copy (with up to
        ``_fee_payer.SPONSORED_SIMULATION_GAS_BUFFER`` more gas, within the
        sponsor policy) only once the sender simulation passed. The sender's
        signature is never sent, and every public Tempo RPC serves ``eth_call``
        (``tempo_simulateV1`` is refused).
        """
        fee_payer = self.fee_payer
        if fee_payer is None:
            raise InternalPaymentError() from RuntimeError("No fee payer to simulate")

        policy = get_policy(
            tx.chain_id, has_key_authorization=getattr(tx, "key_authorization", None) is not None
        )

        def sponsored() -> dict[str, Any]:
            request = _fee_payer.local_sponsored_simulation_request(tx, sender, fee_payer, policy)
            if int(request["gas"], 16) < tx.gas_limit + _fee_payer.SPONSORED_SIMULATION_GAS_BUFFER:
                return _UnpaddedSponsoredSimulation(request)
            return request

        return [self._sender_simulation_request(tx, sender), sponsored]

    @staticmethod
    def _sender_simulation_request(tx: Any, sender: str) -> dict[str, Any]:
        """The ``eth_call`` executing ``tx`` as the sender at its gas, without fees."""
        return _fee_payer.sender_simulation_request(tx, sender)

    async def _fill_hosted_fee_payer(
        self, client: Any, raw_tx: str, request: ChargeRequest
    ) -> tuple[str, list[_SimulationRequest], str, int]:
        """Have the hosted fee payer co-sign a client's 0x78 envelope.

        Mirrors mppx's hosted sponsorship (``preflightSponsorship`` around
        ``fillHostedFeePayerTransaction``): the local sponsor policy is
        enforced and the calls are simulated from the sender before the
        service is asked, so it never sees a transaction this server would
        refuse. Only its signature and fee token are kept; every
        sender-committed field comes from the client's envelope.

        Returns ``(raw_0x76_hex, [sponsored simulation request], sponsor,
        max_fee)``, where ``sponsor`` is recovered from the signature.
        """
        remote = self.remote_fee_payer
        if remote is None:
            raise InternalPaymentError() from RuntimeError("No hosted fee payer configured")
        decoded, _, sender_signature, key_authorization = _fee_payer.decode_sponsored_envelope(
            raw_tx
        )
        # Like mppx's hosted path, the sender signature (secp256k1, keychain,
        # P256, WebAuthn or multisig) is not verified here: it names the sender,
        # and the chain authenticates it when the transaction executes.
        sender = _transaction_sender(raw_tx)
        if sender is None:
            raise VerificationError("Invalid sender signature")
        with _payment_stage.run("assertTransactionPolicy"):
            _fee_payer.assert_envelope_policy(
                decoded, policy=get_policy, has_key_authorization=key_authorization is not None
            )

        rpc_url = self._get_rpc_url()
        transaction = _fee_payer.envelope_transaction(decoded, key_authorization=key_authorization)
        sender_request = self._sender_simulation_request(transaction, sender)
        with _payment_stage.run("preflightSponsorship"):
            await self._simulate_before_broadcast(client, [sender_request], rpc_url)

        try:
            headers = await remote.resolve_headers()
            response = await _post(
                remote.url,
                {
                    "jsonrpc": "2.0",
                    "method": "eth_fillTransaction",
                    "params": [
                        _fee_payer.hosted_fee_payer_request(decoded, sender, key_authorization)
                    ],
                    "id": 1,
                },
                client,
                headers=headers,
            )
            _raise_for_status(response)
            reply = response.json()
        except Exception as err:
            raise InternalPaymentError() from err
        if not is_dict(reply):
            raise InternalPaymentError() from RuntimeError("Fee payer returned an unreadable reply")
        if "error" in reply:
            raise InternalPaymentError() from RuntimeError(
                f"Fee payer signing failed: {_rpc_error_msg(reply)}"
            )

        cosigned, sponsor, fee_token, fee_payer_signature = (
            _fee_payer.complete_hosted_fee_payer_envelope(
                decoded,
                sender_signature,
                reply.get("result"),
                key_authorization=key_authorization,
                allowed_fee_tokens=self.allowed_fee_tokens,
            )
        )
        sponsored = _fee_payer.envelope_transaction(
            decoded, fee_token=fee_token, key_authorization=key_authorization
        )
        # The hosted signature covers the client's gas, so it is simulated as
        # signed (without it the node would bill the sender's fee token), and
        # running out of gas alone passes: a sponsored eth_call needs more gas
        # than mining does, and the sender simulation, which runs first in the
        # payload, checks the broadcast gas. The payload repeats it so every
        # pre-broadcast simulation (including the one after a sponsor-budget
        # wait) rechecks that gas before tolerating out of gas.
        simulation = _UnpaddedSponsoredSimulation(
            _fee_payer.sponsored_simulation_request(sponsored, sender, sponsor, fee_payer_signature)
        )
        max_fee = sponsored.gas_limit * sponsored.max_fee_per_gas
        return cosigned, [sender_request, simulation], sponsor, max_fee

    async def _simulate_and_prepare(
        self,
        client: Any,
        simulate_payload: list[_SimulationRequest],
        rpc_url: str,
        raw_tx: str,
    ) -> None:
        """Run the pre-broadcast simulations, preparing ``raw_tx`` beside the final one.

        ``prepare_broadcast`` starts once every earlier simulation passed. Both must
        succeed; when the final simulation fails, preparation settles before its error
        is raised, so a caller cleaning up on failure never races it (mppx).
        """
        prepare = self._prepare_broadcast
        if prepare is None or not simulate_payload:
            await self._simulate_before_broadcast(client, simulate_payload, rpc_url)
            return
        await self._simulate_before_broadcast(client, simulate_payload[:-1], rpc_url)
        preparing = asyncio.ensure_future(prepare(raw_tx))
        try:
            await self._simulate_before_broadcast(client, simulate_payload[-1:], rpc_url)
        except asyncio.CancelledError:
            # A cancelled request stops preparing too, and still waits for it to settle
            # before its claims are released.
            await _cancel_and_join(preparing)
            raise
        except BaseException:
            try:
                await asyncio.wait({preparing})
            except asyncio.CancelledError:
                await _cancel_and_join(preparing)
                raise
            if not preparing.cancelled():
                preparing.exception()
            raise
        # Awaiting the task directly cancels it when this request is cancelled.
        await preparing

    async def _simulate_before_broadcast(
        self, client: Any, simulate_payload: list[_SimulationRequest], rpc_url: str
    ) -> None:
        """Simulate the co-signed tx with ``eth_call`` and raise if it would fail.

        The requests run in order, and a lazy request is built only once every
        earlier one passed, so a local fee payer signs nothing for a
        transaction whose sender simulation fails. Fails closed: a transport
        error or an unreadable reply is an internal error; an execution error
        (a revert or running out of gas) is a :class:`~mpp.errors.PaymentSimulationError`
        naming the failing phase, with the node's error as its cause. Only a
        sponsored request without the full gas buffer
        (``_UnpaddedSponsoredSimulation``: hosted, or local clamped by the
        sponsor policy) that fails solely by running out of gas passes, matched by the node's
        message (see
        ``_fee_payer.is_out_of_gas_error``); its fee-balance and revert errors
        stay fatal.
        """
        for entry in simulate_payload:
            request = entry() if callable(entry) else entry
            unpadded = isinstance(request, _UnpaddedSponsoredSimulation)
            try:
                response = await _post(
                    rpc_url,
                    {
                        "jsonrpc": "2.0",
                        "method": "eth_call",
                        "params": [request, "latest"],
                        "id": 1,
                    },
                    client,
                )
                _raise_for_status(response)
                result = response.json()
            except Exception as err:
                raise InternalPaymentError() from err
            if not is_dict(result):
                raise InternalPaymentError() from RuntimeError(
                    "Pre-broadcast simulation returned an unreadable reply"
                )
            if "error" not in result:
                if "result" not in result:
                    raise InternalPaymentError() from RuntimeError(
                        "Pre-broadcast simulation returned no result"
                    )
                continue
            error = result.get("error")
            code = error.get("code") if is_dict(error) else None
            message = _rpc_error_msg(result)
            out_of_gas = _fee_payer.is_out_of_gas_error(error)
            if unpadded and out_of_gas:
                continue
            # Tag every node rejection with its phase like mppx, so callers can tell a
            # payer's failure from a sponsor's without matching node messages.
            sponsored = "feePayerSignature" in request
            execution = code in _EXECUTION_ERROR_CODES or "revert" in message.lower() or out_of_gas
            simulation = PaymentSimulationError(
                f"Sponsored transaction would revert in pre-broadcast simulation: {message}"
                if execution
                else f"Pre-broadcast simulation failed: {message}",
                phase="sponsored" if sponsored else "sender",
                sender=request.get("from"),
                fee_payer=request.get("feePayer") if sponsored else None,
                payment_token=_fee_payer.simulation_payment_token(request),
            )
            if execution:
                raise simulation from RpcError(result)
            # Other node errors (such as an insufficient fee token balance) stay an
            # internal error, as in mppx, with the tagged simulation as its cause.
            simulation.__cause__ = RpcError(result)
            raise InternalPaymentError() from simulation

    def _validate_calls(self, calls: tuple[Any, ...], request: ChargeRequest) -> None:
        """Validate that calls match all expected transfers."""
        normalized_calls = [
            ("0x" + bytes(call.to).hex(), int(call.value), call.data.hex()) for call in calls
        ]
        _validate_normalized_calls(normalized_calls, request)

    def _validate_transaction_payload(
        self,
        signature: str,
        request: ChargeRequest,
        *,
        strict: bool = False,
    ) -> list[MatchedTransferLog] | None:
        """Validate a transaction, failing closed for advisory validation.

        Returns the payment legs, or ``None`` when non-strict validation could
        not decode the transaction.
        """
        try:
            from mpp.methods.tempo import _rlp as rlp
        except ImportError as error:
            if strict:
                raise InternalPaymentError() from error
            return None
        try:
            tx_bytes = bytes.fromhex(signature[2:] if signature.startswith("0x") else signature)
        except ValueError as error:
            if strict:
                raise VerificationError("Invalid serialized transaction") from error
            return None
        if not tx_bytes or tx_bytes[0] not in (0x76, 0x78):
            if strict:
                raise VerificationError("Only Tempo (0x76/0x78) transactions are supported")
            return None
        try:
            decoded = rlp.decode(tx_bytes[1:])
        except Exception as error:
            if strict:
                raise VerificationError("Invalid serialized transaction") from error
            return None
        if not is_list(decoded) or len(decoded) < 5:
            if strict:
                raise VerificationError("Invalid serialized transaction")
            return None

        if not isinstance(decoded[0], bytes):
            raise VerificationError("Invalid transaction chain ID")
        if int.from_bytes(decoded[0], "big") != request.methodDetails.chainId:
            raise VerificationError("Transaction chain ID does not match charge chain ID")

        calls_data: list[Any] = decoded[4] if len(decoded) > 4 else []
        if not calls_data:
            raise VerificationError("Transaction contains no calls")

        normalized_calls: list[tuple[str, int, str]] = []
        for call_item in calls_data:
            call_fields: Sequence[Any] = call_item
            if not isinstance(call_fields, (list, tuple)) or len(call_fields) < 3:
                raise VerificationError("Invalid transaction: malformed call data")

            call_to_raw, call_value_raw, call_data_raw = (
                call_fields[0],
                call_fields[1],
                call_fields[2],
            )
            if not isinstance(call_to_raw, bytes) or not isinstance(call_data_raw, bytes):
                raise VerificationError("Invalid transaction: malformed call data")

            if isinstance(call_value_raw, bytes):
                call_value = int.from_bytes(call_value_raw, "big") if call_value_raw else 0
            elif isinstance(call_value_raw, int):
                call_value = call_value_raw
            else:
                raise VerificationError("Invalid transaction: malformed call data")

            normalized_calls.append(("0x" + call_to_raw.hex(), call_value, call_data_raw.hex()))

        return _validate_normalized_calls(normalized_calls, request)
