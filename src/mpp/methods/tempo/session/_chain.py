"""TIP-1034 on-chain reads, writes and credential transaction checks (mppx precompile/Chain.ts).

Async JSON-RPC over httpx. Servers validate and broadcast client-signed `open`
and `topUp` transactions (co-signing them as fee payer when configured) and
send `settle` and `close` themselves; clients build and sign `open` and `topUp`
transactions and send `requestClose` and `withdraw`.
"""

from __future__ import annotations

import asyncio
import contextvars
import functools
import os
import random
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, TypeVar

from eth_hash.auto import keccak

from mpp._defaults import DEFAULT_CONFIRMATION_TIMEOUT, DEFAULT_TIMEOUT
from mpp._typing import is_dict, is_list
from mpp.errors import BadRequestError, PaymentSimulationError, VerificationFailedError
from mpp.methods.tempo.session import _abi as abi
from mpp.methods.tempo.session._channel import compute_channel_id, expiring_nonce_hash
from mpp.methods.tempo.session._configurable import (
    CONFIGURABLE_ACCOUNT_ADDRESS,
    ConfigurableAccount,
    SignerConfigChangedError,
    encode_get_config_commitment,
    is_zero_hash,
)
from mpp.methods.tempo.session._protocol import (
    ESCROW_ADDRESS,
    ZERO_ADDRESS,
    ChannelDescriptor,
)

if TYPE_CHECKING:
    import httpx

    from mpp.methods.tempo.account import TempoAccount

T = TypeVar("T")

EXPIRING_NONCE_KEY = (1 << 256) - 1
"""TIP-1009 expiring nonce key (`U256::MAX`); session transactions always use it."""
EXPIRING_NONCE_VALID_BEFORE_SECS = 60
"""Seconds an expiring-nonce session transaction stays valid by default."""
DEFAULT_GAS_LIMIT = 1_000_000
"""Gas limit used when estimation fails."""
RECEIPT_POLL_INTERVAL = 0.5
"""Seconds between receipt lookups."""
STABLECOIN_DEX = "0xdec0000000000000000000000000000000000000"
"""Tempo stablecoin DEX, the only allowed auto-swap target."""

_APPROVE_SELECTOR = bytes.fromhex("095ea7b3")
_SWAP_EXACT_AMOUNT_OUT_SELECTOR = bytes.fromhex("f0122b75")


class FeePolicyError(ValueError):
    """A session transaction was refused before signing or broadcasting."""


TransactionLabel = Literal["open", "topUp"]


# ──────────────────────────────────────────────────────────────────
# State and reads
# ──────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class ChannelState:
    """On-chain channel state from the TIP20EscrowChannel precompile."""

    settled: int
    deposit: int
    close_requested_at: int


@dataclass(frozen=True, slots=True)
class Channel:
    """On-chain channel descriptor and state."""

    descriptor: ChannelDescriptor
    state: ChannelState


def _state(value: abi.ChannelStateTuple) -> ChannelState:
    # The ABI decoder already rejects words outside uint96.
    return ChannelState(
        settled=value.settled, deposit=value.deposit, close_requested_at=value.close_requested_at
    )


async def _rpc(
    rpc_url: str, method: str, params: list[Any], client: httpx.AsyncClient | None
) -> Any:
    from mpp.methods.tempo._rpc import _rpc_call  # pyright: ignore[reportPrivateUsage]

    return await _rpc_call(rpc_url, method, params, client=client)


def _block_tag(block: int | str | None) -> str:
    if block is None:
        return "latest"
    return hex(block) if isinstance(block, int) else block


async def _eth_call(
    rpc_url: str, to: str, data: str, block: int | str | None, client: httpx.AsyncClient | None
) -> str:
    result = await _rpc(rpc_url, "eth_call", [{"to": to, "data": data}, _block_tag(block)], client)
    if not isinstance(result, str):
        raise RuntimeError("eth_call returned no data")
    return result


async def get_channel(
    rpc_url: str,
    descriptor: ChannelDescriptor,
    *,
    escrow: str = ESCROW_ADDRESS,
    block: int | str | None = None,
    client: httpx.AsyncClient | None = None,
) -> Channel:
    """Read a channel's descriptor and state, optionally at `block`."""
    data = await _eth_call(rpc_url, escrow, abi.encode_get_channel(descriptor), block, client)
    chain_descriptor, state = abi.decode_get_channel(data)
    return Channel(descriptor=chain_descriptor, state=_state(state))


async def get_channel_state(
    rpc_url: str,
    channel_id: str,
    *,
    escrow: str = ESCROW_ADDRESS,
    block: int | str | None = None,
    client: httpx.AsyncClient | None = None,
) -> ChannelState:
    """Read a channel's state by ID, optionally at `block`."""
    data = await _eth_call(rpc_url, escrow, abi.encode_get_channel_state(channel_id), block, client)
    return _state(abi.decode_get_channel_state(data))


async def get_channel_states_batch(
    rpc_url: str,
    channel_ids: Sequence[str],
    *,
    escrow: str = ESCROW_ADDRESS,
    block: int | str | None = None,
    client: httpx.AsyncClient | None = None,
) -> list[ChannelState]:
    """Read several channels' states in one call, optionally at one `block`."""
    data = await _eth_call(
        rpc_url, escrow, abi.encode_get_channel_states_batch(channel_ids), block, client
    )
    return [_state(state) for state in abi.decode_get_channel_states_batch(data)]


async def compute_channel_id_on_chain(
    rpc_url: str,
    descriptor: ChannelDescriptor,
    *,
    escrow: str = ESCROW_ADDRESS,
    client: httpx.AsyncClient | None = None,
) -> str:
    """Ask the precompile for a descriptor's channel ID (`computeChannelId`)."""
    data = await _eth_call(rpc_url, escrow, abi.encode_compute_channel_id(descriptor), None, client)
    return abi.decode_bytes32(data)


async def readback_with_retry(
    read: Callable[[], Awaitable[T]],
    *,
    retries: int = 5,
    delay: float = 0.25,
    should_retry: Callable[[Exception], bool] | None = None,
) -> T:
    """Retry a read pinned to a just-mined block until a lagging RPC replica has it."""
    last_error: Exception | None = None
    for attempt in range(retries + 1):
        try:
            return await read()
        except Exception as error:
            last_error = error
            if should_retry is not None and not should_retry(error):
                break
            if attempt < retries:
                await asyncio.sleep(delay)
    assert last_error is not None
    raise last_error


# ──────────────────────────────────────────────────────────────────
# Broadcast and receipts
# ──────────────────────────────────────────────────────────────────


async def send_raw_transaction(
    rpc_url: str, raw_tx: str, *, client: httpx.AsyncClient | None = None
) -> str:
    """Broadcast a raw transaction; returns its hash."""
    result = await _rpc(rpc_url, "eth_sendRawTransaction", [raw_tx], client)
    if not isinstance(result, str):
        raise RuntimeError("eth_sendRawTransaction returned no hash")
    return result


async def wait_for_successful_receipt(
    rpc_url: str,
    tx_hash: str,
    *,
    client: httpx.AsyncClient | None = None,
    timeout: float = DEFAULT_CONFIRMATION_TIMEOUT,
) -> dict[str, Any]:
    """Wait for a transaction's receipt and reject a reverted one."""
    deadline = time.monotonic() + timeout
    while True:
        receipt = await _rpc(rpc_url, "eth_getTransactionReceipt", [tx_hash], client)
        if is_dict(receipt):
            if receipt.get("status") not in ("0x1", 1):
                raise VerificationFailedError("precompile transaction reverted")
            return receipt
        if time.monotonic() >= deadline:
            raise TimeoutError(f"No receipt for {tx_hash} after {timeout:g}s")
        await asyncio.sleep(RECEIPT_POLL_INTERVAL)


ChannelEventName = Literal["ChannelOpened", "TopUp", "Settled", "ChannelClosed", "CloseRequested"]


def get_channel_event(
    receipt: Mapping[str, Any],
    name: ChannelEventName,
    channel_id: str,
    *,
    escrow: str | None = None,
) -> dict[str, Any]:
    """Return the args of exactly one `name` event for `channel_id` in a receipt.

    With `escrow`, only logs that address emitted count.
    """
    logs = receipt.get("logs")
    matches: list[dict[str, Any]] = []
    for log in logs if is_list(logs) else []:
        if not is_dict(log):
            continue
        if escrow is not None and str(log.get("address", "")).lower() != escrow.lower():
            continue
        topics = log.get("topics")
        if not is_list(topics) or not topics or str(topics[0]).lower() != abi.EVENT_TOPICS[name]:
            continue
        try:
            event = abi.decode_event([str(t) for t in topics], str(log.get("data", "0x")))
        except Exception:
            continue
        if event is not None and str(event.args["channelId"]).lower() == channel_id.lower():
            matches.append(event.args)
    if len(matches) != 1:
        raise VerificationFailedError(
            f"expected one {name} event for credential channelId in receipt"
        )
    return matches[0]


def get_opening_commitment(
    receipt: Mapping[str, Any],
    descriptor: ChannelDescriptor,
    channel_id: str,
    *,
    escrow: str | None = None,
) -> str | None:
    """The TIP-1166 opening commitment an `open` receipt cached for `channel_id`, else None.

    From T15 the escrow emits `OpeningCommitmentRecorded` when the channel's voucher signer has a
    config commitment, which the salt must equal. No event means the opening commitment is zero.
    """
    logs = receipt.get("logs")
    matches: list[dict[str, Any]] = []
    for log in logs if is_list(logs) else []:
        if not is_dict(log):
            continue
        if escrow is not None and str(log.get("address", "")).lower() != escrow.lower():
            continue
        topics = log.get("topics")
        if (
            not is_list(topics)
            or not topics
            or str(topics[0]).lower() != abi.EVENT_TOPICS["OpeningCommitmentRecorded"]
        ):
            continue
        try:
            event = abi.decode_event([str(t) for t in topics], str(log.get("data", "0x")))
        except Exception:
            event = None
        if event is None:
            # Skipping it could read a nonzero opening commitment as zero.
            raise VerificationFailedError("undecodable OpeningCommitmentRecorded event in receipt")
        if str(event.args["channelId"]).lower() == channel_id.lower():
            matches.append(event.args)
    if not matches:
        return None
    if len(matches) > 1:
        raise VerificationFailedError(
            "expected at most one OpeningCommitmentRecorded event for credential channelId "
            "in receipt"
        )
    signer = str(matches[0]["signer"])
    commitment = str(matches[0]["commitment"]).lower()
    expected_signer = descriptor.authorized_signer
    if is_zero_hash(expected_signer):
        expected_signer = descriptor.payer
    if signer.lower() != expected_signer.lower():
        raise VerificationFailedError("OpeningCommitmentRecorded signer does not match descriptor")
    if commitment != descriptor.salt.lower() or is_zero_hash(commitment):
        raise VerificationFailedError("OpeningCommitmentRecorded commitment does not match salt")
    return commitment


async def get_config_commitment(
    rpc_url: str,
    account: str,
    *,
    block: int | str | None = None,
    client: httpx.AsyncClient | None = None,
) -> str:
    """The TIP-1107 config commitment of `account` (zero when it has none)."""
    result = await _eth_call(
        rpc_url, CONFIGURABLE_ACCOUNT_ADDRESS, encode_get_config_commitment(account), block, client
    )
    raw = bytes.fromhex(str(result).removeprefix("0x"))
    if not raw:
        # A chain without the configurable account precompile has no commitments.
        return "0x" + "00" * 32
    if len(raw) != 32:
        raise ValueError("unexpected getConfigCommitment result")
    return "0x" + raw.hex()


async def verify_voucher_on_chain(
    rpc_url: str,
    descriptor: ChannelDescriptor,
    cumulative_amount: int,
    signature: str,
    *,
    escrow: str,
    client: httpx.AsyncClient | None = None,
) -> bool:
    """Whether the escrow's T15 verifyVoucher view accepts signature (TIP-1166).

    The escrow checks it against the channel's opening commitment, so this decides a channel
    whose opening commitment is not known here. Raises when the call fails.
    """
    data = abi.encode_verify_voucher(descriptor, cumulative_amount, signature)
    return abi.decode_bool(await _eth_call(rpc_url, escrow, data, None, client))


async def resolve_open_salt(
    rpc_url: str,
    signer: ConfigurableAccount,
    *,
    client: httpx.AsyncClient | None = None,
) -> str:
    """The default `open` salt for a configurable account voucher signer (TIP-1166).

    From T15 the escrow requires the salt of a channel whose signer has a config commitment
    to equal it, so this returns the signer's on-chain commitment. A signer that has not
    registered a configuration yet has none: it signs with its version-zero config and the
    salt stays random. The open is signed by the payer's own key (primitive or keychain),
    never by the configurable account, so it cannot register the account (TIP-1107
    registration runs only for a transaction the account signs with ``0x05``); the commitment
    when the open executes is the one read here.
    """
    on_chain = await get_config_commitment(rpc_url, signer.address, client=client)
    if not is_zero_hash(on_chain):
        if int(on_chain, 16) != int(signer.commitment, 16):
            raise ValueError(
                f"Configurable account {signer.address} holds a config whose commitment "
                f"{signer.commitment} does not match its on-chain commitment {on_chain}. "
                "Use the account's current config."
            )
        return on_chain
    if signer.config.version != 0:
        raise ValueError(
            f"Configurable account {signer.address} has no on-chain config, so it needs its "
            "version-zero config to sign vouchers."
        )
    return "0x" + os.urandom(32).hex()


def signer_config_error(error: BaseException) -> SignerConfigChangedError | None:
    """Map a TIP-1166 `SignerConfigChanged` or `RootKeyRetired` revert to a typed error."""
    from mpp.methods.tempo._rpc import RpcError

    if not isinstance(error, RpcError):
        return None
    detail = error.response.get("error")
    data: object = detail.get("data") if is_dict(detail) else None
    if is_dict(data):
        data = data.get("data")
    if not isinstance(data, str):
        return None
    try:
        raw = bytes.fromhex(data.removeprefix("0x"))
    except ValueError:
        return None
    for reason in ("SignerConfigChanged", "RootKeyRetired"):
        if raw[:4] == abi.ERROR_SELECTORS[reason] and len(raw) == 36:
            return SignerConfigChangedError(signer="0x" + raw[16:36].hex(), reason=reason)
    return None


def _receipt_block(receipt: Mapping[str, Any]) -> int | None:
    block = receipt.get("blockNumber")
    if isinstance(block, str):
        return int(block, 16)
    return block if isinstance(block, int) else None


def validate_channel_opened_receipt(
    *,
    chain_id: int,
    descriptor: ChannelDescriptor,
    emitted_channel_id: str,
    emitted_deposit: int,
    emitted_expiring_nonce_hash: str,
    escrow: str,
    expected_channel_id: str,
    open_deposit: int,
) -> None:
    """Check a `ChannelOpened` event against the open calldata, descriptor and credential."""
    if emitted_channel_id.lower() != expected_channel_id.lower():
        raise VerificationFailedError("ChannelOpened channelId does not match credential")
    if emitted_expiring_nonce_hash.lower() != descriptor.expiring_nonce_hash.lower():
        raise VerificationFailedError("ChannelOpened expiringNonceHash does not match descriptor")
    if emitted_deposit != open_deposit:
        raise VerificationFailedError("ChannelOpened deposit does not match calldata")
    confirmed = compute_channel_id(descriptor, chain_id=chain_id, escrow=escrow)
    if confirmed.lower() != emitted_channel_id.lower():
        raise VerificationFailedError("descriptor does not match ChannelOpened channelId")


def validate_open_readback_state(*, emitted_deposit: int, state: ChannelState) -> None:
    """Check the state read back after an open."""
    if state.deposit != emitted_deposit or state.settled != 0 or state.close_requested_at != 0:
        raise VerificationFailedError("on-chain channel state does not match open receipt")


def validate_top_up_receipt(*, emitted_channel_id: str, expected_channel_id: str) -> None:
    """Check a `TopUp` event belongs to the credential's channel."""
    if emitted_channel_id.lower() != expected_channel_id.lower():
        raise VerificationFailedError("TopUp channelId does not match credential")


def validate_top_up_readback_state(*, new_deposit: int, state: ChannelState) -> None:
    """Check the state read back after a top-up."""
    if state.deposit != new_deposit:
        raise VerificationFailedError("on-chain channel state does not match topUp receipt")


# ──────────────────────────────────────────────────────────────────
# Calldata checks (mppx server/ChannelOps.ts)
# ──────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class OpenCall:
    """Decoded, uint96-checked `open` calldata."""

    payee: str
    operator: str
    token: str
    deposit: int
    salt: str
    authorized_signer: str


def _same_address(a: str, b: str) -> bool:
    return a.lower() == b.lower()


def parse_open_call(
    data: str,
    *,
    payee: str | None = None,
    operator: str | None = None,
    token: str | None = None,
    authorized_signer: str | None = None,
    deposit: int | None = None,
) -> OpenCall:
    """Decode `open` calldata and check it against the expected values given."""
    try:
        decoded = abi.decode_open(data)
    except ValueError as error:
        raise VerificationFailedError("Expected TIP-1034 open calldata") from error
    call = OpenCall(
        payee=decoded["payee"],
        operator=decoded["operator"],
        token=decoded["token"],
        deposit=decoded["deposit"],
        salt=decoded["salt"],
        authorized_signer=decoded["authorizedSigner"],
    )
    if payee is not None and not _same_address(call.payee, payee):
        raise VerificationFailedError("TIP-1034 open payee does not match challenge")
    if operator is not None and not _same_address(call.operator, operator):
        raise VerificationFailedError("TIP-1034 open operator does not match challenge")
    if token is not None and not _same_address(call.token, token):
        raise VerificationFailedError("TIP-1034 open token does not match challenge")
    if authorized_signer is not None and not _same_address(
        call.authorized_signer, authorized_signer
    ):
        raise VerificationFailedError("TIP-1034 open authorizedSigner does not match credential")
    if deposit is not None and call.deposit != deposit:
        raise VerificationFailedError("TIP-1034 open deposit does not match challenge")
    return call


def same_channel_descriptor(actual: ChannelDescriptor, expected: ChannelDescriptor) -> bool:
    """Compare descriptors, addresses and hashes case-insensitively."""
    return all(
        getattr(actual, field).lower() == getattr(expected, field).lower()
        for field in (
            "payer",
            "payee",
            "operator",
            "token",
            "salt",
            "authorized_signer",
            "expiring_nonce_hash",
        )
    )


def parse_top_up_call(
    data: str,
    *,
    descriptor: ChannelDescriptor | None = None,
    additional_deposit: int | None = None,
) -> tuple[ChannelDescriptor, int]:
    """Decode `topUp` calldata and check it against the expected values given."""
    try:
        call_descriptor, amount = abi.decode_top_up(data)
    except ValueError as error:
        raise VerificationFailedError("Expected TIP-1034 topUp calldata") from error
    if descriptor is not None and not same_channel_descriptor(call_descriptor, descriptor):
        raise VerificationFailedError("TIP-1034 topUp descriptor does not match stored channel")
    if additional_deposit is not None and amount != additional_deposit:
        raise VerificationFailedError("TIP-1034 topUp deposit does not match credential")
    return call_descriptor, amount


def descriptor_from_open(
    *,
    open_call: OpenCall,
    payer: str,
    expiring_nonce_hash: str,
    chain_id: int,
    escrow: str = ESCROW_ADDRESS,
    channel_id: str | None = None,
) -> ChannelDescriptor:
    """Build the descriptor an accepted `open` call creates, checking `channel_id` if given."""
    descriptor = ChannelDescriptor(
        payer=payer,
        payee=open_call.payee,
        operator=open_call.operator,
        token=open_call.token,
        salt=open_call.salt,
        authorized_signer=open_call.authorized_signer,
        expiring_nonce_hash=expiring_nonce_hash,
    )
    if channel_id is not None:
        computed = compute_channel_id(descriptor, chain_id=chain_id, escrow=escrow)
        if computed.lower() != channel_id.lower():
            raise VerificationFailedError(
                "TIP-1034 ChannelOpened channelId does not match descriptor"
            )
    return descriptor


def _validate_auto_swap_prefix(
    prefix_calls: Sequence[tuple[str, int, bytes]],
    *,
    amount_out: int,
    currency: str,
    label: TransactionLabel,
) -> None:
    """Allow only `approve` + `swapExactAmountOut` on the DEX buying the channel token."""
    from eth_abi.abi import decode, encode

    if not prefix_calls:
        return

    def fail(reason: str) -> VerificationFailedError:
        return VerificationFailedError(f"TIP-1034 {label} auto-swap {reason}")

    if len(prefix_calls) != 2:
        raise fail("must contain exactly approve and swap calls")
    (approve_to, approve_value, approve_data), (swap_to, swap_value, swap_data) = prefix_calls
    if not approve_data or not swap_data:
        raise fail("call is missing a target or calldata")
    if approve_value != 0 or swap_value != 0:
        raise fail("calls must not transfer native value")
    if not _same_address(swap_to, STABLECOIN_DEX):
        raise fail("targets the wrong DEX")
    if approve_data[:4] != _APPROVE_SELECTOR or swap_data[:4] != _SWAP_EXACT_AMOUNT_OUT_SELECTOR:
        raise fail("must contain approve followed by swapExactAmountOut")
    try:
        spender, approved = decode(["address", "uint256"], approve_data[4:])
    except Exception as error:
        raise fail("approval calldata is invalid") from error
    try:
        token_in, token_out, swap_amount_out, max_amount_in = decode(
            ["address", "address", "uint128", "uint128"], swap_data[4:]
        )
    except Exception as error:
        raise fail("swap calldata is invalid") from error
    if not _same_address(approve_to, token_in):
        raise fail("approval token does not match swap input")
    if not _same_address(spender, STABLECOIN_DEX):
        raise fail("approval spender is not the DEX")
    if approved != max_amount_in:
        raise fail("approval amount does not match swap maximum input")
    if not _same_address(token_out, currency):
        raise fail("output token does not match channel currency")
    if swap_amount_out <= 0 or swap_amount_out > amount_out:
        raise fail("output amount must be positive and not exceed channel deposit")
    if _same_address(token_in, token_out):
        raise fail("input and output tokens must differ")
    if approve_data[4:] != encode(["address", "uint256"], [spender, approved]):
        raise fail("approval calldata is not canonical")
    if swap_data[4:] != encode(
        ["address", "address", "uint128", "uint128"],
        [token_in, token_out, swap_amount_out, max_amount_in],
    ):
        raise fail("swap calldata is not canonical")


# ──────────────────────────────────────────────────────────────────
# Client-signed credential transactions (server side)
# ──────────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class ParsedCredentialTransaction:
    """A client-signed Tempo transaction carrying one escrow management call."""

    raw: str
    type_id: int
    sender: str
    chain_id: int
    calls: tuple[tuple[str, int, bytes], ...]
    valid_before: int | None
    has_key_authorization: bool

    @property
    def management_call(self) -> tuple[str, int, bytes]:
        return self.calls[-1]


def is_fee_payer_envelope(serialized_transaction: str) -> bool:
    """Return whether a serialized transaction starts with Tempo's 0x78 fee-payer envelope tag."""
    try:
        tx_bytes = bytes.fromhex(serialized_transaction.removeprefix("0x"))
    except ValueError:
        return False
    return tx_bytes[:1] == b"\x78"


def is_self_paid_transaction(serialized_transaction: str) -> bool:
    """Return whether a serialized transaction starts with Tempo's 0x76 self-paid tag."""
    try:
        tx_bytes = bytes.fromhex(serialized_transaction.removeprefix("0x"))
    except ValueError:
        return False
    return tx_bytes[:1] == b"\x76"


def parse_credential_transaction(
    serialized_transaction: str,
    *,
    escrow_contract: str,
    label: TransactionLabel,
    fee_payer: bool = False,
) -> ParsedCredentialTransaction:
    """Decode a client-signed 0x76 (or, when sponsored, 0x78) management transaction.

    It must hold one escrow call, optionally preceded by an auto-swap's
    `approve` and `swapExactAmountOut`.
    """
    from mpp.methods.tempo import _rlp as rlp
    from mpp.methods.tempo.intents import (
        _transaction_sender,  # pyright: ignore[reportPrivateUsage]
    )

    try:
        tx_bytes = bytes.fromhex(serialized_transaction.removeprefix("0x"))
    except ValueError as error:
        raise BadRequestError("Invalid serialized transaction") from error
    allowed_types = (b"\x76", b"\x78") if fee_payer else (b"\x76",)
    if tx_bytes[:1] not in allowed_types:
        raise BadRequestError(
            "Only Tempo (0x76/0x78) transactions are supported"
            if fee_payer
            else "Only signed Tempo (0x76) transactions are supported without a fee payer"
        )
    try:
        fields = rlp.decode(tx_bytes[1:])
    except Exception as error:
        raise BadRequestError("Invalid serialized transaction") from error
    if not is_list(fields) or len(fields) not in (14, 15) or not is_list(fields[4]):
        raise BadRequestError("Invalid serialized transaction")

    calls: list[tuple[str, int, bytes]] = []
    for call in fields[4]:
        if not is_list(call) or len(call) != 3:
            raise BadRequestError("Invalid serialized transaction")
        to, value, data = call
        if not isinstance(to, bytes) or not isinstance(value, bytes) or not isinstance(data, bytes):
            raise BadRequestError("Invalid serialized transaction")
        calls.append(("0x" + to.hex(), int.from_bytes(value, "big"), data))

    if len(calls) not in (1, 3):
        raise VerificationFailedError(
            f"TIP-1034 {label} transaction must contain one management call, "
            "optionally preceded by an auto-swap"
        )
    to, _, data = calls[-1]
    if len(to) != 42 or not _same_address(to, escrow_contract):
        raise VerificationFailedError(f"TIP-1034 {label} transaction targets the wrong address")
    if not data:
        raise VerificationFailedError(f"TIP-1034 {label} transaction is missing calldata")

    sender = _transaction_sender(serialized_transaction)
    if sender is None:
        raise BadRequestError(
            "Transaction must be signed by the sender before fee payer co-signing"
        )
    chain_id = int.from_bytes(fields[0], "big") if isinstance(fields[0], bytes) else -1
    valid_before_raw = fields[8]
    valid_before = (
        int.from_bytes(valid_before_raw, "big")
        if isinstance(valid_before_raw, bytes) and valid_before_raw
        else None
    )
    from eth_utils.address import to_checksum_address

    return ParsedCredentialTransaction(
        raw=serialized_transaction,
        type_id=tx_bytes[0],
        sender=to_checksum_address(sender),
        chain_id=chain_id,
        calls=tuple(calls),
        valid_before=valid_before,
        # 14 fields without a key authorization, 15 with one.
        has_key_authorization=len(fields) == 15,
    )


def _challenge_max_valid_before(challenge_expires: str | None) -> int | None:
    if not challenge_expires:
        return None
    from datetime import datetime

    expires = datetime.fromisoformat(challenge_expires.replace("Z", "+00:00"))
    return int(expires.timestamp()) + 60


def _cosign(
    parsed: ParsedCredentialTransaction,
    *,
    chain_id: int,
    fee_payer: TempoAccount,
    fee_payer_policy: Mapping[str, int] | None,
    allowed_fee_tokens: Sequence[str],
    challenge_expires: str | None,
    require_remaining_validity: bool = True,
) -> tuple[str, Any, str]:
    """Check sponsorship policy and co-sign a 0x78 session envelope."""
    from mpp.errors import VerificationError
    from mpp.methods.tempo import _fee_payer
    from mpp.methods.tempo.fee_payer_policy import get_policy

    if parsed.type_id != 0x78:
        raise BadRequestError("Fee-sponsored session transactions must be 0x78 fee payer envelopes")
    if parsed.chain_id != chain_id:
        raise VerificationError(
            "Invalid transaction: fee-sponsored transaction chainId does not match challenge"
        )

    def validate_calls(calls: tuple[Any, ...]) -> None:
        for call in calls:
            if int(call.value) != 0:
                raise VerificationError(
                    "Invalid transaction: fee-sponsored transaction call value is not allowed"
                )

    return _fee_payer.cosign_fee_payer_envelope(
        parsed.raw,
        fee_payer=fee_payer,
        policy=functools.partial(get_policy, overrides=fee_payer_policy),
        fee_token=allowed_fee_tokens[0] if allowed_fee_tokens else None,
        validate_calls=validate_calls,
        require_remaining_validity=require_remaining_validity,
        allowed_fee_tokens=allowed_fee_tokens,
        max_valid_before=_challenge_max_valid_before(challenge_expires),
    )


@dataclass(frozen=True, slots=True)
class ValidatedOpenTransaction:
    """Fields recovered from a validated client-signed `open` transaction."""

    descriptor: ChannelDescriptor
    expiring_nonce_hash: str
    open_deposit: int
    transaction: ParsedCredentialTransaction


def validate_open_credential_transaction(
    *,
    serialized_transaction: str,
    chain_id: int,
    escrow_contract: str,
    expected_authorized_signer: str,
    expected_channel_id: str,
    expected_currency: str,
    expected_expiring_nonce_hash: str,
    expected_operator: str,
    expected_payee: str,
    expected_payer: str,
    fee_payer: TempoAccount | None = None,
    fee_payer_policy: Mapping[str, int] | None = None,
    allowed_fee_tokens: Sequence[str] | None = None,
    challenge_expires: str | None = None,
) -> ValidatedOpenTransaction:
    """Validate the immutable fields of a client-signed `open` transaction without sending it.

    The descriptor's payer is the transaction's sender (`expected_payer` is used
    only when no sender can be derived, as in mppx); the channel ID and
    expiring nonce hash must match the credential.
    """
    parsed = parse_credential_transaction(
        serialized_transaction,
        escrow_contract=escrow_contract,
        label="open",
        fee_payer=fee_payer is not None,
    )
    payer = parsed.sender or expected_payer
    _, _, data = parsed.management_call
    open_call = parse_open_call(
        "0x" + data.hex(),
        payee=expected_payee,
        token=expected_currency,
        operator=expected_operator,
        authorized_signer=expected_authorized_signer,
    )
    _validate_auto_swap_prefix(
        parsed.calls[:-1], amount_out=open_call.deposit, currency=expected_currency, label="open"
    )
    descriptor = descriptor_from_open(
        open_call=open_call,
        payer=payer,
        expiring_nonce_hash=expected_expiring_nonce_hash,
        chain_id=chain_id,
        escrow=escrow_contract,
        channel_id=expected_channel_id,
    )
    if fee_payer is not None:
        _cosign(
            parsed,
            chain_id=chain_id,
            fee_payer=fee_payer,
            fee_payer_policy=fee_payer_policy,
            allowed_fee_tokens=allowed_fee_tokens or [expected_currency],
            challenge_expires=challenge_expires,
        )
    computed_hash = expiring_nonce_hash(
        serialized_transaction, payer, fee_payer=True if fee_payer is not None else None
    )
    if computed_hash.lower() != descriptor.expiring_nonce_hash.lower():
        raise VerificationFailedError("credential expiringNonceHash does not match transaction")
    return ValidatedOpenTransaction(
        descriptor=descriptor,
        expiring_nonce_hash=computed_hash,
        open_deposit=open_call.deposit,
        transaction=parsed,
    )


@dataclass(frozen=True, slots=True)
class ValidatedTopUpTransaction:
    """A validated client-signed `topUp` transaction."""

    additional_deposit: int
    transaction: ParsedCredentialTransaction


def validate_top_up_credential_transaction(
    *,
    serialized_transaction: str,
    additional_deposit: int,
    chain_id: int,
    descriptor: ChannelDescriptor,
    escrow_contract: str,
    expected_channel_id: str,
    expected_currency: str,
    fee_payer: TempoAccount | None = None,
    fee_payer_policy: Mapping[str, int] | None = None,
    allowed_fee_tokens: Sequence[str] | None = None,
    challenge_expires: str | None = None,
) -> ValidatedTopUpTransaction:
    """Validate the immutable fields of a client-signed `topUp` transaction."""
    parsed = parse_credential_transaction(
        serialized_transaction,
        escrow_contract=escrow_contract,
        label="topUp",
        fee_payer=fee_payer is not None,
    )
    _, _, data = parsed.management_call
    _, amount = parse_top_up_call(
        "0x" + data.hex(), descriptor=descriptor, additional_deposit=additional_deposit
    )
    _validate_auto_swap_prefix(
        parsed.calls[:-1], amount_out=additional_deposit, currency=expected_currency, label="topUp"
    )
    if fee_payer is not None:
        _cosign(
            parsed,
            chain_id=chain_id,
            fee_payer=fee_payer,
            fee_payer_policy=fee_payer_policy,
            allowed_fee_tokens=allowed_fee_tokens or [expected_currency],
            challenge_expires=challenge_expires,
        )
    return ValidatedTopUpTransaction(additional_deposit=amount, transaction=parsed)


async def _simulate_call(
    rpc_url: str,
    request: dict[str, Any],
    client: httpx.AsyncClient | None,
    *,
    phase: Literal["sender", "sponsored"] | None = None,
) -> None:
    """Run ``request`` with ``eth_call``; a node error fails verification.

    With ``phase`` (a sponsorship preflight), an execution failure (a revert or
    running out of gas) is a :class:`~mpp.errors.PaymentSimulationError` naming
    it, with the same message. Any other node error stays the untagged
    verification failure, with the tagged error as its cause, as the charge
    preflight does. Transport errors propagate unwrapped.
    """
    try:
        await _rpc(rpc_url, "eth_call", [request, "latest"], client)
    except RuntimeError as error:
        if phase is None:
            raise VerificationFailedError(f"{error}") from error
        from mpp.methods.tempo import _fee_payer
        from mpp.methods.tempo._rpc import RpcError

        simulation = PaymentSimulationError(
            f"Payment verification failed: {error}.",
            phase=phase,
            sender=request.get("from"),
            fee_payer=request.get("feePayer") if phase == "sponsored" else None,
            payment_token=_fee_payer.simulation_payment_token(request),
        )
        node_error = error.response.get("error") if isinstance(error, RpcError) else None
        code = node_error.get("code") if is_dict(node_error) else None
        message = node_error.get("message") if is_dict(node_error) else None
        if not isinstance(message, str):
            message = str(error)
        if code == 3 or "revert" in message.lower() or _fee_payer.is_out_of_gas_error(error):
            raise simulation from error
        simulation.__cause__ = error
        raise VerificationFailedError(f"{error}") from simulation


def _rpc_calls(calls: Sequence[tuple[str, int, bytes]]) -> list[dict[str, str]]:
    return [{"to": to, "value": hex(value), "data": "0x" + data.hex()} for to, value, data in calls]


async def simulate_credential_transaction(
    rpc_url: str,
    transaction: ParsedCredentialTransaction,
    *,
    fee_payer: TempoAccount | None = None,
    client: httpx.AsyncClient | None = None,
) -> None:
    """Simulate an unsponsored client-signed session transaction without broadcasting it.

    Sponsored transactions are simulated around co-signing, in
    :func:`send_credential_transaction`.
    """
    if fee_payer is not None:
        return
    await _simulate_call(
        rpc_url, {"from": transaction.sender, "calls": _rpc_calls(transaction.calls)}, client
    )


sponsored_sends: contextvars.ContextVar[list[str] | None] = contextvars.ContextVar(
    "sponsored_sends", default=None
)
"""When set, collects transactions whose sponsor signatures may have reached the node,
including signed simulations that can be reconstructed and broadcast outside this client."""


async def send_credential_transaction(
    rpc_url: str,
    transaction: ParsedCredentialTransaction,
    *,
    chain_id: int,
    label: TransactionLabel,
    expected_currency: str,
    fee_payer: TempoAccount | None = None,
    fee_payer_policy: Mapping[str, int] | None = None,
    allowed_fee_tokens: Sequence[str] | None = None,
    challenge_expires: str | None = None,
    client: httpx.AsyncClient | None = None,
    before_sponsor_exposure: Callable[[], Awaitable[None]] | None = None,
) -> dict[str, Any]:
    """Broadcast a client-signed management transaction and wait for its receipt.

    With `fee_payer`, the transaction is simulated as the sender at its gas
    limit without fees, then the 0x78 envelope is co-signed, simulated with
    `eth_call` as the sponsored transaction (a fee payer signed copy with up to
    `SPONSORED_SIMULATION_GAS_BUFFER` more gas, within the sponsor policy) and
    checked for remaining validity before broadcast.
    """
    from mpp._proxy import async_client
    from mpp.methods.tempo import _fee_payer
    from mpp.methods.tempo.fee_payer_policy import get_policy

    owns_client = client is None
    http = client or async_client(timeout=DEFAULT_TIMEOUT)
    try:
        raw = transaction.raw
        if fee_payer is not None:
            # Like mppx FeePayer.preflightSponsorship: execute the transaction
            # as the sender at its broadcast gas limit (no fee fields, so no
            # fee-token balance check) before co-signing, which refuses a gas
            # limit too low for the mined transaction; then the completed
            # envelope with its fee payer, fee token and a fee payer signature
            # (signed only now, after the sender simulation passed), since
            # Tempo nodes bill the sender of an eth_call that lacks one.
            decoded, _, _, key_authorization = _fee_payer.decode_sponsored_envelope(raw)
            await _simulate_call(
                rpc_url,
                _fee_payer.sender_simulation_request(
                    _fee_payer.envelope_transaction(decoded, key_authorization=key_authorization),
                    transaction.sender,
                ),
                http,
                phase="sender",
            )
            raw, cosigned, sender = _cosign(
                transaction,
                chain_id=chain_id,
                fee_payer=fee_payer,
                fee_payer_policy=fee_payer_policy,
                allowed_fee_tokens=allowed_fee_tokens or [expected_currency],
                challenge_expires=challenge_expires,
            )
            sponsored = _fee_payer.local_sponsored_simulation_request(
                cosigned,
                sender,
                fee_payer,
                get_policy(
                    chain_id,
                    fee_payer_policy,
                    has_key_authorization=key_authorization is not None,
                ),
            )
            if before_sponsor_exposure is not None:
                await before_sponsor_exposure()
            # The RPC can combine this signature with the payer's envelope and broadcast.
            # A simulation error therefore does not prove that sponsorship was unused.
            sends = sponsored_sends.get()
            if sends is not None:
                sends.append(raw)
            try:
                await _simulate_call(rpc_url, sponsored, http, phase="sponsored")
            except VerificationFailedError as error:
                # Padding clamped by the sponsor policy may lack the sponsored
                # eth_call's extra gas; the sender simulation checked the
                # broadcast gas, so running out of gas alone passes then.
                padded = int(sponsored["gas"], 16)
                full = cosigned.gas_limit + _fee_payer.SPONSORED_SIMULATION_GAS_BUFFER
                if padded >= full or not _fee_payer.is_out_of_gas_error(error):
                    raise
            if transaction.valid_before is not None:
                _fee_payer.assert_remaining_validity(transaction.valid_before)
        tx_hash = await send_raw_transaction(rpc_url, raw, client=http)
        try:
            return await wait_for_successful_receipt(rpc_url, tx_hash, client=http)
        except VerificationFailedError as error:
            raise VerificationFailedError(
                f"{label} precompile transaction reverted: {tx_hash}"
            ) from error
    finally:
        if owns_client:
            await http.aclose()


@dataclass(frozen=True, slots=True)
class BroadcastOpenResult:
    """A verified, mined `open` transaction."""

    tx_hash: str
    descriptor: ChannelDescriptor
    state: ChannelState
    expiring_nonce_hash: str
    open_deposit: int
    opening_commitment: str | None = None
    """TIP-1166 config commitment the escrow cached for the signer at open, if it had one."""


async def broadcast_open_transaction(
    rpc_url: str,
    *,
    serialized_transaction: str,
    chain_id: int,
    escrow_contract: str,
    expected_authorized_signer: str,
    expected_channel_id: str,
    expected_currency: str,
    expected_expiring_nonce_hash: str,
    expected_operator: str,
    expected_payee: str,
    expected_payer: str,
    fee_payer: TempoAccount | None = None,
    fee_payer_policy: Mapping[str, int] | None = None,
    allowed_fee_tokens: Sequence[str] | None = None,
    challenge_expires: str | None = None,
    before_broadcast: Callable[[ValidatedOpenTransaction], Awaitable[None] | None] | None = None,
    client: httpx.AsyncClient | None = None,
    before_sponsor_exposure: Callable[[], Awaitable[None]] | None = None,
) -> BroadcastOpenResult:
    """Validate, broadcast and verify a client-signed `open` transaction.

    Checks the `ChannelOpened` event against the calldata and credential, then
    reads the channel back at the receipt's block. A `OpeningCommitmentRecorded` event
    (TIP-1166) for the channel becomes the result's `opening_commitment`.
    """
    validated = validate_open_credential_transaction(
        serialized_transaction=serialized_transaction,
        chain_id=chain_id,
        escrow_contract=escrow_contract,
        expected_authorized_signer=expected_authorized_signer,
        expected_channel_id=expected_channel_id,
        expected_currency=expected_currency,
        expected_expiring_nonce_hash=expected_expiring_nonce_hash,
        expected_operator=expected_operator,
        expected_payee=expected_payee,
        expected_payer=expected_payer,
        fee_payer=fee_payer,
        fee_payer_policy=fee_payer_policy,
        allowed_fee_tokens=allowed_fee_tokens,
        challenge_expires=challenge_expires,
    )
    if before_broadcast is not None:
        pending = before_broadcast(validated)
        if pending is not None:
            await pending
    receipt = await send_credential_transaction(
        rpc_url,
        validated.transaction,
        chain_id=chain_id,
        label="open",
        expected_currency=expected_currency,
        fee_payer=fee_payer,
        fee_payer_policy=fee_payer_policy,
        allowed_fee_tokens=allowed_fee_tokens,
        challenge_expires=challenge_expires,
        client=client,
        before_sponsor_exposure=before_sponsor_exposure,
    )
    opened = get_channel_event(
        receipt, "ChannelOpened", expected_channel_id, escrow=escrow_contract
    )
    validate_channel_opened_receipt(
        chain_id=chain_id,
        descriptor=validated.descriptor,
        emitted_channel_id=opened["channelId"],
        emitted_deposit=opened["deposit"],
        emitted_expiring_nonce_hash=opened["expiringNonceHash"],
        escrow=escrow_contract,
        expected_channel_id=expected_channel_id,
        open_deposit=validated.open_deposit,
    )
    opening_commitment = get_opening_commitment(
        receipt, validated.descriptor, expected_channel_id, escrow=escrow_contract
    )
    block = _receipt_block(receipt)
    channel = await readback_with_retry(
        lambda: get_channel(
            rpc_url, validated.descriptor, escrow=escrow_contract, block=block, client=client
        )
    )
    validate_open_readback_state(emitted_deposit=opened["deposit"], state=channel.state)
    return BroadcastOpenResult(
        tx_hash=str(receipt["transactionHash"]),
        descriptor=validated.descriptor,
        state=channel.state,
        expiring_nonce_hash=opened["expiringNonceHash"],
        open_deposit=validated.open_deposit,
        opening_commitment=opening_commitment,
    )


@dataclass(frozen=True, slots=True)
class BroadcastTopUpResult:
    """A verified, mined `topUp` transaction."""

    tx_hash: str
    new_deposit: int
    state: ChannelState


async def broadcast_top_up_transaction(
    rpc_url: str,
    *,
    serialized_transaction: str,
    additional_deposit: int,
    chain_id: int,
    descriptor: ChannelDescriptor,
    escrow_contract: str,
    expected_channel_id: str,
    expected_currency: str,
    fee_payer: TempoAccount | None = None,
    fee_payer_policy: Mapping[str, int] | None = None,
    allowed_fee_tokens: Sequence[str] | None = None,
    challenge_expires: str | None = None,
    client: httpx.AsyncClient | None = None,
    before_sponsor_exposure: Callable[[], Awaitable[None]] | None = None,
) -> BroadcastTopUpResult:
    """Validate, broadcast and verify a client-signed `topUp` transaction."""
    validated = validate_top_up_credential_transaction(
        serialized_transaction=serialized_transaction,
        additional_deposit=additional_deposit,
        chain_id=chain_id,
        descriptor=descriptor,
        escrow_contract=escrow_contract,
        expected_channel_id=expected_channel_id,
        expected_currency=expected_currency,
        fee_payer=fee_payer,
        fee_payer_policy=fee_payer_policy,
        allowed_fee_tokens=allowed_fee_tokens,
        challenge_expires=challenge_expires,
    )
    receipt = await send_credential_transaction(
        rpc_url,
        validated.transaction,
        chain_id=chain_id,
        label="topUp",
        expected_currency=expected_currency,
        fee_payer=fee_payer,
        fee_payer_policy=fee_payer_policy,
        allowed_fee_tokens=allowed_fee_tokens,
        challenge_expires=challenge_expires,
        client=client,
        before_sponsor_exposure=before_sponsor_exposure,
    )
    topped_up = get_channel_event(receipt, "TopUp", expected_channel_id, escrow=escrow_contract)
    validate_top_up_receipt(
        emitted_channel_id=topped_up["channelId"], expected_channel_id=expected_channel_id
    )
    block = _receipt_block(receipt)
    state = await readback_with_retry(
        lambda: get_channel_state(
            rpc_url, topped_up["channelId"], escrow=escrow_contract, block=block, client=client
        )
    )
    validate_top_up_readback_state(new_deposit=topped_up["newDeposit"], state=state)
    return BroadcastTopUpResult(
        tx_hash=str(receipt["transactionHash"]), new_deposit=topped_up["newDeposit"], state=state
    )


# ──────────────────────────────────────────────────────────────────
# Building and sending transactions
# ──────────────────────────────────────────────────────────────────


async def _estimate_gas(
    rpc_url: str,
    sender: str,
    calls: Sequence[tuple[str, str]],
    client: httpx.AsyncClient | None,
    *,
    valid_before: int,
    required: bool = False,
    key_id: str | None = None,
    payment: bool = False,
) -> int:
    """Estimated gas plus headroom; ``required`` raises instead of using the default limit.

    ``key_id`` names the access key that signs for ``sender``, so the node checks its
    spending limits. With ``payment``, a spending-limit or balance revert raises
    ``SpendingLimitExceededError`` or ``InsufficientBalanceError`` (mppx#1293).
    """
    request: dict[str, Any] = {
        "from": sender,
        "calls": [{"to": to, "value": "0x0", "data": data} for to, data in calls],
        "nonceKey": hex(EXPIRING_NONCE_KEY),
        # Expiring-nonce transactions must carry validBefore to execute.
        "validBefore": hex(valid_before),
    }
    if key_id is not None:
        request["keyId"] = key_id
    try:
        estimated = int(await _rpc(rpc_url, "eth_estimateGas", [request, "latest"], client), 16)
    except Exception as error:
        mapped = signer_config_error(error)
        if mapped is not None:
            raise mapped from error
        if payment:
            from mpp.methods.tempo._simulation import simulation_error

            simulated = simulation_error(error, account=sender, access_key=key_id)
            if simulated is not None:
                raise simulated from error
        if required:
            raise
        return DEFAULT_GAS_LIMIT
    # Headroom for the expiring-nonce and signature checks the estimate may not price.
    return estimated + estimated // 5 + 25_000


async def _build_signed_transaction(
    account: TempoAccount,
    calls: Sequence[tuple[str, str]],
    *,
    rpc_url: str,
    chain_id: int | None,
    fee_token: str | None,
    awaiting_fee_payer: bool,
    root_account: str | None,
    valid_before: int | None,
    valid_after: int | None,
    client: httpx.AsyncClient | None,
    estimate_required: bool = False,
    payer_fee_policy: Mapping[str, int] | None = None,
    payment: bool = False,
) -> tuple[Any, int]:
    """Build and sender-sign an expiring-nonce Tempo transaction; returns (tx, chain_id)."""
    # pytempo ships no type information.
    from pytempo import Call, TempoTransaction  # pyright: ignore[reportMissingTypeStubs]

    from mpp.methods.tempo.fee_payer_policy import _get_payer_policy, get_policy

    sender = root_account or account.address
    chain_hex, gas_hex = await asyncio.gather(
        _rpc(rpc_url, "eth_chainId", [], client),
        _rpc(rpc_url, "eth_gasPrice", [], client),
    )
    rpc_chain_id = int(chain_hex, 16)
    if chain_id is not None and rpc_chain_id != chain_id:
        raise ValueError(f"Chain ID mismatch: RPC returned {rpc_chain_id}, expected {chain_id}")
    gas_price = int(gas_hex, 16)
    policy = (
        get_policy(rpc_chain_id)
        if awaiting_fee_payer
        else _get_payer_policy(rpc_chain_id, payer_fee_policy)
    )
    if not awaiting_fee_payer and (gas_price < 0 or gas_price > policy.max_fee_per_gas):
        raise FeePolicyError("RPC gas-price quote exceeds payer fee policy")
    priority_fee = min(gas_price, policy.max_priority_fee_per_gas)
    valid_before = valid_before or int(time.time()) + EXPIRING_NONCE_VALID_BEFORE_SECS
    # Preparation estimates gas, which simulates the calls as the signing key, so a payment the
    # key's spending limit or the account's balance cannot cover fails here, before signing.
    gas_limit = await _estimate_gas(
        rpc_url,
        sender,
        calls,
        client,
        valid_before=valid_before,
        required=estimate_required,
        key_id=account.address if root_account is not None else None,
        payment=payment,
    )
    if not awaiting_fee_payer and gas_limit * gas_price > policy.max_total_fee:
        raise FeePolicyError("Transaction exceeds payer total-fee budget")
    if not awaiting_fee_payer and gas_limit > policy.max_gas:
        raise FeePolicyError("Transaction exceeds payer gas budget")
    tx = TempoTransaction.create(
        chain_id=rpc_chain_id,
        gas_limit=gas_limit,
        max_fee_per_gas=gas_price,
        max_priority_fee_per_gas=priority_fee,
        nonce=0,
        nonce_key=EXPIRING_NONCE_KEY,
        fee_token=fee_token,
        awaiting_fee_payer=awaiting_fee_payer,
        valid_before=valid_before,
        valid_after=valid_after,
        calls=tuple(Call.create(to=to, value=0, data=data) for to, data in calls),
    )
    if root_account is not None:
        from pytempo import sign_tx_access_key  # pyright: ignore[reportMissingTypeStubs]

        return sign_tx_access_key(tx, account.private_key, root_account), rpc_chain_id
    return tx.sign(account.private_key), rpc_chain_id


def _serialize_client_transaction(signed: Any, awaiting_fee_payer: bool) -> str:
    if awaiting_fee_payer:
        from mpp.methods.tempo.fee_payer_envelope import encode_fee_payer_envelope

        return "0x" + encode_fee_payer_envelope(signed).hex()
    return "0x" + signed.encode().hex()


def _random_valid_after() -> int:
    """Random past seconds that keep otherwise identical expiring transactions distinct."""
    latest = int(time.time()) - 60
    if latest <= 0:
        return 0
    return random.SystemRandom().randrange(latest)


async def build_open_transaction(
    account: TempoAccount,
    *,
    rpc_url: str,
    payee: str,
    token: str,
    deposit: int,
    chain_id: int | None = None,
    escrow: str = ESCROW_ADDRESS,
    operator: str = ZERO_ADDRESS,
    authorized_signer: str | None = None,
    salt: str | None = None,
    fee_payer: bool = False,
    fee_token: str | None = None,
    prefix_calls: Sequence[tuple[str, str]] = (),
    root_account: str | None = None,
    valid_before: int | None = None,
    client: httpx.AsyncClient | None = None,
    voucher_signer: Any = None,
) -> tuple[str, ChannelDescriptor, str]:
    """Build and sign an expiring-nonce `open` transaction (mppx `createOpenPayload`).

    Returns `(raw_tx, descriptor, channel_id)`. The payer is `root_account` when
    signing with an access key, else `account`; the authorized signer defaults
    to `account` (the access key, when one signs). With `fee_payer`, `raw_tx` is
    a 0x78 fee payer envelope for the server to co-sign. The fee token defaults
    to `token`. `prefix_calls` are `(to, data)` calls run first, such as an auto-swap.

    `voucher_signer`, when given, is the channel's authorized signer. When it is a TIP-1166
    `ConfigurableAccount`, the salt defaults to its on-chain config commitment (T15
    requires it), else the salt is random. An explicit `salt` always wins.
    """
    payer = root_account or account.address
    if voucher_signer is not None and authorized_signer is None:
        authorized_signer = str(voucher_signer.address)
    signer = authorized_signer or account.address
    if salt is None and isinstance(voucher_signer, ConfigurableAccount):
        salt = await resolve_open_salt(rpc_url, voucher_signer, client=client)
    channel_salt = salt or "0x" + os.urandom(32).hex()
    # A fixed salt (such as a signer's config commitment) no longer tells apart two opens with
    # the same parameters built in the same second, so vary the transaction's valid_after.
    open_valid_after = None if salt is None else _random_valid_after()
    open_data = abi.encode_open(
        payee=payee,
        operator=operator,
        token=token,
        deposit=deposit,
        salt=channel_salt,
        authorized_signer=signer,
    )
    signed, resolved_chain_id = await _build_signed_transaction(
        account,
        [*prefix_calls, (escrow, open_data)],
        rpc_url=rpc_url,
        chain_id=chain_id,
        fee_token=fee_token or token,
        awaiting_fee_payer=fee_payer,
        root_account=root_account,
        valid_before=valid_before,
        valid_after=open_valid_after,
        client=client,
        payment=True,
    )
    raw_tx = _serialize_client_transaction(signed, fee_payer)
    descriptor = ChannelDescriptor(
        payer=payer,
        payee=payee,
        operator=operator,
        token=token,
        salt=channel_salt,
        authorized_signer=signer,
        expiring_nonce_hash=expiring_nonce_hash(raw_tx, payer, fee_payer=fee_payer or None),
    )
    channel_id = compute_channel_id(descriptor, chain_id=resolved_chain_id, escrow=escrow)
    return raw_tx, descriptor, channel_id


async def build_top_up_transaction(
    account: TempoAccount,
    descriptor: ChannelDescriptor,
    additional_deposit: int,
    *,
    rpc_url: str,
    chain_id: int | None = None,
    escrow: str = ESCROW_ADDRESS,
    fee_payer: bool = False,
    fee_token: str | None = None,
    prefix_calls: Sequence[tuple[str, str]] = (),
    root_account: str | None = None,
    valid_before: int | None = None,
    client: httpx.AsyncClient | None = None,
) -> str:
    """Build and sign an expiring-nonce `topUp` transaction (mppx `createTopUpPayload`).

    Uses a random past `valid_after` so identical top-ups stay distinct. Raises
    `SignerConfigChangedError` when the escrow refuses the top-up because the channel's
    voucher signer changed its configuration (TIP-1166).
    """
    try:
        signed, _ = await _build_signed_transaction(
            account,
            [*prefix_calls, (escrow, abi.encode_top_up(descriptor, additional_deposit))],
            rpc_url=rpc_url,
            chain_id=chain_id,
            fee_token=fee_token or descriptor.token,
            awaiting_fee_payer=fee_payer,
            root_account=root_account,
            valid_before=valid_before,
            valid_after=_random_valid_after(),
            client=client,
            payment=True,
        )
    except SignerConfigChangedError as error:
        if chain_id is not None and error.channel_id is None:
            error.channel_id = compute_channel_id(descriptor, chain_id=chain_id, escrow=escrow)
        raise
    return _serialize_client_transaction(signed, fee_payer)


async def resolve_fee_token(
    rpc_url: str,
    account: str,
    candidates: Sequence[str],
    *,
    min_balance: int | None = None,
    client: httpx.AsyncClient | None = None,
) -> str | None:
    """The first candidate fee token `account` holds, else the fallback (mppx's resolveFeeToken).

    With `min_balance`, an estimate of the fee, a candidate whose balance covers it comes first.
    """
    from mpp.methods.tempo._fee_token import resolve_fee_token as _resolve
    from mpp.methods.tempo._rpc import _tip20_balance  # pyright: ignore[reportPrivateUsage]

    async def balance_of(token: str) -> int:
        return await _tip20_balance(rpc_url, token, account, client=client)

    return await _resolve(
        candidates, balance_of, min_balance, min_balance_is_estimate=min_balance is not None
    )


# How long an account paying its own fee looks for a funded fee token before leaving the choice
# to the chain, and how much of the transaction's validity, already running, it leaves to prepare
# and send it.
_OWN_FEE_TOKEN_TIMEOUT_SECONDS = 5.0
_OWN_FEE_TOKEN_RESERVE_SECONDS = 15.0


async def _own_fee_token(
    rpc_url: str,
    account: str,
    candidates: Sequence[str],
    *,
    min_balance: int,
    valid_before: int | None,
    client: httpx.AsyncClient | None,
) -> str | None:
    """The fee token named by an account that pays its own fee for a settle or close, as mppx.

    The first of its fee-token preference, the chain's default currency and `candidates` whose
    balance covers `min_balance`. Only the default fee stablecoins among `candidates` count,
    since another channel token may not pay fees. ``None`` leaves the choice to the chain: when
    none is funded, the preference or its balance can't be read, or the search takes too long for
    `valid_before`.
    """
    from mpp.methods.tempo._defaults import DEFAULT_CURRENCIES
    from mpp.methods.tempo._fee_token import (
        decode_user_token,
        default_fee_tokens,
        user_token_call,
    )
    from mpp.methods.tempo._rpc import _tip20_balance  # pyright: ignore[reportPrivateUsage]

    async def find() -> str | None:
        chain_id = int(await _rpc(rpc_url, "eth_chainId", [], client), 16)
        supported = {token.lower() for token in default_fee_tokens(chain_id)}
        own = [token for token in candidates if token.lower() in supported]
        if not own:
            return None
        # Naming a token overrides the preference, so one that can't be read names none.
        preferred = decode_user_token(
            await _rpc(rpc_url, "eth_call", [user_token_call(account), "latest"], client)
        )
        read: set[str] = set()
        for token in (preferred, DEFAULT_CURRENCIES.get(chain_id), *own):
            if token is None or token.lower() in read:
                continue
            read.add(token.lower())
            try:
                balance = await _tip20_balance(rpc_url, token, account, client=client)
            except Exception:
                if token == preferred:
                    return None
                continue
            if balance >= min_balance:
                return token
        return None

    timeout = _OWN_FEE_TOKEN_TIMEOUT_SECONDS
    if valid_before is not None:
        timeout = min(timeout, valid_before - time.time() - _OWN_FEE_TOKEN_RESERVE_SECONDS)
    if timeout <= 0:
        return None
    try:
        return await asyncio.wait_for(find(), timeout)
    except Exception:
        return None


async def _send_precompile_transaction(
    rpc_url: str,
    account: TempoAccount,
    data: str,
    label: str,
    *,
    escrow: str,
    fee_payer: TempoAccount | None,
    fee_payer_policy: Mapping[str, int] | None,
    fee_token: str | None,
    candidate_fee_tokens: Sequence[str] | None,
    valid_before: int | None,
    client: httpx.AsyncClient | None,
    before_sponsor_exposure: Callable[[str], Awaitable[None]] | None = None,
) -> str:
    """Sign and send one escrow call from `account`, sponsored by `fee_payer` when given."""
    from mpp.methods.tempo._defaults import DEFAULT_CURRENCIES, fee_tokens_for_chain
    from mpp.methods.tempo._fee_token import DEFAULT_FEE_BUDGET, fee_budget
    from mpp.methods.tempo.fee_payer_policy import get_policy

    sponsored = fee_payer is not None and not _same_address(fee_payer.address, account.address)
    resolved_fee_token = fee_token
    if fee_payer is not None and resolved_fee_token is None:
        candidates = candidate_fee_tokens
        if candidates is None:
            chain_id = int(await _rpc(rpc_url, "eth_chainId", [], client), 16)
            # As mppx, the chain's default currency comes before the default fee tokens.
            default = DEFAULT_CURRENCIES.get(chain_id)
            candidates = (*((default,) if default else ()), *fee_tokens_for_chain(chain_id))
        resolved_fee_token = await resolve_fee_token(
            rpc_url,
            fee_payer.address,
            candidates,
            min_balance=DEFAULT_FEE_BUDGET,
            client=client,
        )

    async def own_fee_token(min_balance: int) -> str | None:
        return await _own_fee_token(
            rpc_url,
            account.address,
            candidate_fee_tokens or (),
            min_balance=min_balance,
            valid_before=valid_before,
            client=client,
        )

    names_own_token = fee_payer is None and fee_token is None and bool(candidate_fee_tokens)
    if names_own_token:
        resolved_fee_token = await own_fee_token(DEFAULT_FEE_BUDGET)

    async def build() -> tuple[Any, int]:
        return await _build_signed_transaction(
            account,
            [(escrow, data)],
            rpc_url=rpc_url,
            chain_id=None,
            fee_token=resolved_fee_token,
            awaiting_fee_payer=sponsored,
            root_account=None,
            valid_before=valid_before,
            valid_after=None,
            client=client,
            # Like viem, a call whose gas estimate fails (it would revert) is never sent.
            estimate_required=True,
            payer_fee_policy=fee_payer_policy,
        )

    signed, chain_id = await build()
    if names_own_token and resolved_fee_token is not None:
        # The token was picked for an assumed fee. When this transaction can cost more, it must
        # cover that instead.
        fee = fee_budget(signed.gas_limit, signed.max_fee_per_gas)
        if fee is not None and fee > DEFAULT_FEE_BUDGET:
            picked, resolved_fee_token = resolved_fee_token, await own_fee_token(fee)
            if resolved_fee_token != picked:
                signed, chain_id = await build()
                # Rebuilding fetches a fresh gas price and estimate. Never broadcast a
                # named replacement on a higher quote it was not checked against.
                rebuilt_fee = fee_budget(signed.gas_limit, signed.max_fee_per_gas)
                if (
                    resolved_fee_token is not None
                    and rebuilt_fee is not None
                    and rebuilt_fee > fee
                    and await own_fee_token(rebuilt_fee) != resolved_fee_token
                ):
                    raise VerificationFailedError("Unconfirmed funds for rebuilt fee")
    if sponsored:
        assert fee_payer is not None
        policy = get_policy(chain_id, fee_payer_policy)
        if signed.gas_limit > policy.max_gas:
            raise BadRequestError("fee-payer policy maxGas exceeded")
        if signed.max_fee_per_gas > policy.max_fee_per_gas:
            raise BadRequestError("fee-payer policy maxFeePerGas exceeded")
        if signed.max_priority_fee_per_gas > policy.max_priority_fee_per_gas:
            raise BadRequestError("fee-payer policy maxPriorityFeePerGas exceeded")
        if signed.gas_limit * signed.max_fee_per_gas > policy.max_total_fee:
            raise BadRequestError("fee-payer policy maxTotalFee exceeded")
        signed = signed.sign(fee_payer.private_key, for_fee_payer=True)
    raw = signed.encode()
    if before_sponsor_exposure is not None:
        await before_sponsor_exposure("0x" + keccak(raw).hex())
    tx_hash = await send_raw_transaction(rpc_url, "0x" + raw.hex(), client=client)
    if sponsored:
        try:
            await wait_for_successful_receipt(rpc_url, tx_hash, client=client)
        except VerificationFailedError as error:
            raise VerificationFailedError(
                f"{label} precompile transaction reverted: {tx_hash}"
            ) from error
    return tx_hash


async def settle_on_chain(
    rpc_url: str,
    account: TempoAccount,
    descriptor: ChannelDescriptor,
    cumulative_amount: int,
    signature: str,
    *,
    escrow: str = ESCROW_ADDRESS,
    fee_payer: TempoAccount | None = None,
    fee_payer_policy: Mapping[str, int] | None = None,
    fee_token: str | None = None,
    candidate_fee_tokens: Sequence[str] | None = None,
    valid_before: int | None = None,
    client: httpx.AsyncClient | None = None,
) -> str:
    """Send `settle(descriptor, cumulativeAmount, signature)` as the payee or operator.

    Returns the transaction hash; a sponsored send also waits for a successful receipt.
    """
    return await _send_precompile_transaction(
        rpc_url,
        account,
        abi.encode_settle(descriptor, cumulative_amount, signature),
        "settle",
        escrow=escrow,
        fee_payer=fee_payer,
        fee_payer_policy=fee_payer_policy,
        fee_token=fee_token,
        candidate_fee_tokens=candidate_fee_tokens,
        valid_before=valid_before,
        client=client,
    )


async def close_on_chain(
    rpc_url: str,
    account: TempoAccount,
    descriptor: ChannelDescriptor,
    cumulative_amount: int,
    capture_amount: int,
    signature: str,
    *,
    escrow: str = ESCROW_ADDRESS,
    fee_payer: TempoAccount | None = None,
    fee_payer_policy: Mapping[str, int] | None = None,
    fee_token: str | None = None,
    candidate_fee_tokens: Sequence[str] | None = None,
    valid_before: int | None = None,
    client: httpx.AsyncClient | None = None,
    before_sponsor_exposure: Callable[[str], Awaitable[None]] | None = None,
) -> str:
    """Send the payee's `close(descriptor, cumulativeAmount, captureAmount, signature)`."""
    return await _send_precompile_transaction(
        rpc_url,
        account,
        abi.encode_close(descriptor, cumulative_amount, capture_amount, signature),
        "close",
        escrow=escrow,
        fee_payer=fee_payer,
        fee_payer_policy=fee_payer_policy,
        fee_token=fee_token,
        candidate_fee_tokens=candidate_fee_tokens,
        valid_before=valid_before,
        client=client,
        before_sponsor_exposure=before_sponsor_exposure,
    )


async def request_close_on_chain(
    rpc_url: str,
    account: TempoAccount,
    descriptor: ChannelDescriptor,
    *,
    escrow: str = ESCROW_ADDRESS,
    fee_payer: TempoAccount | None = None,
    fee_payer_policy: Mapping[str, int] | None = None,
    fee_token: str | None = None,
    candidate_fee_tokens: Sequence[str] | None = None,
    valid_before: int | None = None,
    client: httpx.AsyncClient | None = None,
) -> str:
    """Send the payer's `requestClose(descriptor)`, starting the close grace period."""
    return await _send_precompile_transaction(
        rpc_url,
        account,
        abi.encode_request_close(descriptor),
        "requestClose",
        escrow=escrow,
        fee_payer=fee_payer,
        fee_payer_policy=fee_payer_policy,
        fee_token=fee_token,
        candidate_fee_tokens=candidate_fee_tokens,
        valid_before=valid_before,
        client=client,
    )
