"""Tempo charge for clients.

:func:`charge` returns the :class:`~mpp.runtime.ClientMethod` that pays Tempo
charge challenges; :class:`TempoMethod` implements its credential creation.
"""

from __future__ import annotations

import asyncio
import json
import math
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
from typing import TYPE_CHECKING, Any, cast

import rfc8785

from mpp import Challenge, Credential, _body_digest
from mpp._parsing import MAX_AUTHORIZATION_SIZE, assert_not_legacy_unicode_escaped
from mpp._spend_fee import fee_limit
from mpp._typing import is_dict, is_list
from mpp.errors import (
    PaymentExpiredError,
    PaymentOutcomeUnknownError,
    ZoneSettlementPendingError,
    ZoneWithdrawalBouncedError,
)
from mpp.methods.tempo import _machine_token
from mpp.methods.tempo import _zone as _zones
from mpp.methods.tempo._attribution import encode as encode_attribution
from mpp.methods.tempo._defaults import (
    CHAIN_ID,
    MACH,
    OUSD,
    PATH_USD,
    RPC_URL,
    USDC,
    default_currencies_for_chain,
    default_currency_for_chain,
    fee_tokens_for_chain,
    rpc_url_for_chain,
    token_label,
)
from mpp.methods.tempo._fee_token import (
    DEFAULT_FEE_BUDGET,
    access_key_fee_token,
    access_key_fee_tokens,
    decode_user_token,
    default_fee_tokens,
    payer_fee_token,
    resolve_fee_token,
    user_token_call,
)
from mpp.methods.tempo._rpc import _rpc_call, _tip20_balance, estimate_gas
from mpp.methods.tempo._simulation import simulation_error
from mpp.methods.tempo.fee_payer_policy import (
    MIN_REMAINING_VALIDITY_SECONDS,
    _get_payer_policy,
    get_policy,
)

if TYPE_CHECKING:
    from collections.abc import Sequence

    import httpx

    from mpp.methods.tempo.account import TempoAccount
    from mpp.methods.tempo.schemas import ChargeMode
    from mpp.runtime import ClientMethod


# Tempo AA (type-0x76) transactions have higher intrinsic gas than legacy txs
# (~270k for a single TIP-20 transfer). A safe static limit avoids the need for
# AA-aware eth_estimateGas calls, matching the approach used by mpp-rs.
DEFAULT_GAS_LIMIT = 1_000_000
EXPIRING_NONCE_KEY = (1 << 256) - 1  # U256::MAX
# Lifetime of the expiring-nonce ``valid_before`` the client signs, capped at
# the challenge expiry + 1. Sponsoring servers require at least
# MIN_REMAINING_VALIDITY_SECONDS (15s) of remaining validity at cosigning, so a
# 60s window leaves about 45s for client/server clock skew, signing and the
# HTTP and RPC round trips. Deliberately wider than mppx's 25s, and well under
# Tempo's expiring-nonce cap (300s since T11; it was 30s before).
EXPIRING_NONCE_VALID_BEFORE_SECS = 60
FEE_PAYER_VALID_BEFORE_SECS = EXPIRING_NONCE_VALID_BEFORE_SECS  # Deprecated alias.
# Tempo gas prices use attodollars (10^-18 USD) while TIP-20 fee tokens use
# microdollars (10^-6 USD).
ATTODOLLARS_PER_MICRODOLLAR = 10**12
_CHAIN_ID_UNSET = object()
_ADDRESS_RE = re.compile(r"0x[a-fA-F0-9]{40}")
_BLOCK_HASH_RE = re.compile(r"0x[a-fA-F0-9]{64}")
_ATOMIC_AMOUNT_RE = re.compile(r"[0-9]+")
_CAPS_REQUIRE_CURRENCY_PIN = (
    "Tempo charge max_amount and max_atomic_amount require a currency pin "
    "(currency= or currencies=)."
)


class TransactionError(Exception):
    """Transaction building or submission failed.

    Error messages are sanitized to avoid leaking sensitive transaction data.
    """


class InsufficientFundsError(TransactionError):
    """The payer lacks the charge currency and no auto-swap route can acquire it."""

    def __init__(self, currency: str) -> None:
        super().__init__(
            f"Insufficient funds: no balance in {currency} and no viable swap route from "
            "fallback currencies."
        )
        self.currency = currency


# Fallback currencies an auto-swap pays from, in priority order (as mppx's AutoSwap
# defaultCurrencies): OUSD, USDC.e, then pathUSD.
AUTO_SWAP_CURRENCIES: tuple[str, ...] = (OUSD, USDC, PATH_USD)
# keccak256("quoteSwapExactAmountOut(address,address,uint128)")[:4]
_QUOTE_SWAP_EXACT_AMOUNT_OUT_SELECTOR = "1576fa0e"
# The AccountKeychain precompile, which holds access keys and their spending limits.
_ACCOUNT_KEYCHAIN = "0xaAAAaaAA00000000000000000000000000000000"
# keccak256("getKey(address,address)")[:4]
_GET_KEY_SELECTOR = "bc298553"
# keccak256("getRemainingLimit(address,address,address)")[:4]
_GET_REMAINING_LIMIT_SELECTOR = "63b4290d"


@dataclass(frozen=True)
class AutoSwap:
    """Auto-swap options for :func:`charge`.

    Attributes:
        token_in: Currencies to swap from, in priority order. The default
            fallback currencies (OUSD, then USDC.e, then pathUSD) are tried
            after them unless ``fallback`` is ``False``.
        slippage: Maximum slippage over the DEX quote, in percent (``1`` = 1%).
        fallback: Whether to also try the default currencies after
            ``token_in``. ``False`` swaps only from ``token_in``, as an
            allowlist. Ignored without ``token_in``.
    """

    token_in: Sequence[str] | None = None
    slippage: float = 1
    fallback: bool = True

    def __post_init__(self) -> None:
        if isinstance(self.token_in, str):
            raise ValueError("AutoSwap token_in must be a sequence of addresses")
        if not math.isfinite(self.slippage) or self.slippage < 0:
            raise ValueError("AutoSwap slippage must be a non-negative percentage")

    def currencies(self) -> tuple[str, ...]:
        """Return the currencies to swap from, explicit ones first."""
        explicit = tuple(self.token_in or ())
        if self.token_in is not None and not self.fallback:
            return explicit
        chosen = {token.lower() for token in explicit}
        return explicit + tuple(t for t in AUTO_SWAP_CURRENCIES if t.lower() not in chosen)


async def _find_auto_swap_calls(
    auto_swap: AutoSwap,
    *,
    account: str,
    amount_out: int,
    token_out: str,
    rpc_url: str,
    fee_headroom: int = 0,
    token_in: str | None = None,
    trusted_currencies: Sequence[str] | None = None,
    client: Any | None = None,
    key_limits: Mapping[str, int] | None = None,
) -> tuple[list[tuple[str, str]], dict[str, int]]:
    """Return ``(to, data)`` approve and swap calls that top ``token_out`` up to ``amount_out``.

    Also returns the balance each token's calls spend, keyed by lowercase
    address. ``fee_headroom`` buys that much more ``token_out`` so the
    payer's existing balance can pay the transaction fee. ``token_in``
    limits the swap to that one fallback currency. ``trusted_currencies``, when
    given, are the only currencies a swap may buy. ``key_limits`` maps
    lowercase tokens to the signing access key's remaining spending limit: a
    currency whose limit covers the swap is preferred over an earlier one whose
    limit does not. Returns no calls when ``account`` already holds enough
    ``token_out``. Charge and session clients share it.

    Raises:
        InsufficientFundsError: When no fallback currency can fund the swap.
    """
    from mpp.methods.tempo.intents import (
        APPROVE_SELECTOR,
        STABLECOIN_DEX,
        SWAP_EXACT_AMOUNT_OUT_SELECTOR,
    )

    rpc: dict[str, Any] = {} if client is None else {"client": client}
    candidates = [
        t
        for t in auto_swap.currencies()
        if t.lower() != token_out.lower() and (token_in is None or t.lower() == token_in.lower())
    ]
    target, *balances = await asyncio.gather(
        _tip20_balance(rpc_url, token_out, account, **rpc),
        *(_tip20_balance(rpc_url, token, account, **rpc) for token in candidates),
        return_exceptions=True,
    )
    held = 0 if isinstance(target, BaseException) else target
    if held >= amount_out + fee_headroom:
        return [], {}
    if trusted_currencies is not None and token_out.lower() not in {
        t.lower() for t in trusted_currencies
    }:
        # A recipient allowlist does not protect funds swapped into a token
        # the challenge names: only buy currencies the client chose.
        raise TransactionError(
            f"Auto-swap with expected_recipients only buys a pinned or fallback "
            f"currency, not {token_out}"
        )
    # Buy only the shortfall; the payer's existing balance covers the rest.
    deficit = amount_out + fee_headroom - held
    slippage_bps = math.floor(auto_swap.slippage * 100 + 0.5)
    over_limit: tuple[list[tuple[str, str]], dict[str, int]] | None = None
    for candidate, balance in zip(candidates, balances, strict=True):
        if isinstance(balance, BaseException) or balance <= 0:
            continue
        quote = {
            "to": STABLECOIN_DEX,
            "data": "0x"
            + _QUOTE_SWAP_EXACT_AMOUNT_OUT_SELECTOR
            + _abi_words(candidate, token_out, deficit),
        }
        try:
            quoted = int(await _rpc_call(rpc_url, "eth_call", [quote, "latest"], **rpc), 16)
        except Exception:
            continue
        max_amount_in = quoted + quoted * slippage_bps // 10_000
        # The swap may spend up to the slippage-adjusted maximum.
        if balance < max_amount_in:
            continue
        calls = [
            (candidate, f"0x{APPROVE_SELECTOR}" + _abi_words(STABLECOIN_DEX, max_amount_in)),
            (
                STABLECOIN_DEX,
                f"0x{SWAP_EXACT_AMOUNT_OUT_SELECTOR}"
                + _abi_words(candidate, token_out, deficit, max_amount_in),
            ),
        ]
        spent = {
            candidate.lower(): max_amount_in,
            token_out.lower(): max(0, amount_out - deficit),
        }
        limit = None if key_limits is None else key_limits.get(candidate.lower())
        if limit is not None and limit < max_amount_in:
            # The access key cannot spend this much of it: try the next currency first.
            over_limit = over_limit or (calls, spent)
            continue
        return calls, spent
    if over_limit is not None:
        return over_limit
    raise InsufficientFundsError(token_out)


# ──────────────────────────────────────────────────────────────────
# Charge client method
# ──────────────────────────────────────────────────────────────────


@dataclass(frozen=True, kw_only=True)
class Zone:
    """Pays charges from a Zone balance when a challenge accepts that Zone.

    The client withdraws the charge amount from the Zone to the recipient with
    a challenge-bound memo, waits for the withdrawal to settle on Tempo, and
    sends a ``zone`` credential naming the settlement transaction. Challenges
    that do not accept the Zone, and split payments, are paid on Tempo as usual.

    Attributes:
        rpc_url: RPC endpoint of the Zone chain.
        account: Account that holds the Zone balance and signs the withdrawal.
            Defaults to the charge account (and its ``root_account``).
        chain_id: Zone chain ID. Read from ``rpc_url`` when omitted.
        zone_id: Zone ID. Derived from the Zone chain ID when omitted.
        parent_chain_id: Tempo chain the Zone settles on. Derived from the
            Zone chain ID when omitted; a Zone ID is only unique per parent
            chain, so the client pays from the Zone only on this chain.
        settlement_timeout: Seconds to wait for the withdrawal to settle on
            Tempo (default: 60). The wait also ends at the challenge expiry.
            Tempo is always checked once, so 0 checks without waiting.
        http_client: httpx client every Zone RPC call goes through, owned by
            the caller. Set the Zone's ``X-Authorization-Token`` header on it.
    """

    rpc_url: str
    account: TempoAccount | None = None
    chain_id: int | None = None
    zone_id: int | None = None
    parent_chain_id: int | None = None
    settlement_timeout: float | None = None
    http_client: httpx.AsyncClient | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        """Reject options that would fail only after an irreversible withdrawal."""
        timeout = self.settlement_timeout
        if timeout is not None and (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))  # pyright: ignore[reportUnnecessaryIsInstance]
            or not math.isfinite(timeout)
            or timeout < 0
        ):
            raise ValueError("zone.settlement_timeout must be a finite, non-negative number.")
        if self.zone_id is not None and not _zones.is_id(self.zone_id):
            raise ValueError(f"Invalid Zone ID: {self.zone_id!r}")
        if self.chain_id is not None:
            _assert_zone_chain(self.zone_id, self.chain_id)
            _assert_zone_parent_chain(self.parent_chain_id, self.chain_id)


def _assert_rpc_chain_id(chain_id: int, expected_chain_id: int | None) -> None:
    """Reject a Tempo RPC that serves another chain than the client's policy pins."""
    if expected_chain_id is not None and chain_id != expected_chain_id:
        raise TransactionError(
            f"Chain ID mismatch: RPC returned {chain_id}, "
            f"expected {expected_chain_id} from client policy"
        )


def _assert_zone_chain(zone_id: int | None, chain_id: int) -> None:
    """Reject a ``zone_id`` that names another Zone than the one its chain ID derives."""
    # Only chain IDs that follow a known Zone scheme name their Zone.
    if zone_id is None or _zones.parent_chain_id_from_chain_id(chain_id) is None:
        return
    derived = _zones.id_from_chain_id(chain_id)
    if derived != zone_id:
        raise ValueError(
            f"zone.zone_id {zone_id} does not match Zone {derived} of the Zone chain {chain_id}."
        )


def _assert_zone_parent_chain(parent_chain_id: int | None, chain_id: int) -> None:
    """Reject a ``parent_chain_id`` other than the parent its Zone chain ID derives.

    Selection trusts an explicit parent chain over the derived one, so a
    contradicting one would withdraw for a Zone on another chain.
    """
    derived = _zones.parent_chain_id_from_chain_id(chain_id)
    if parent_chain_id is not None and derived is not None and derived != parent_chain_id:
        raise ValueError(
            f"zone.parent_chain_id {parent_chain_id} does not match parent chain {derived} "
            f"of the Zone chain {chain_id}."
        )


# Seconds the client allows for sending a Zone withdrawal before it waits for settlement.
_ZONE_SUBMISSION_MARGIN = 15.0
# Seconds to look for a withdrawal's receipt on the Zone after its send response fails.
_ZONE_RECEIPT_RECOVERY_TIMEOUT = 15.0
# Seconds the first receipt lookup may take even when the recovery budget is spent.
_ZONE_RECEIPT_FIRST_LOOKUP = 0.5
# Gas added to the Zone's estimate for the signature, as the Tempo transfer path does.
_ZONE_GAS_MARGIN = 5_000
# Seconds a sender tag lookup on the Zone may take once the Challenge expired: a
# settlement from before the expiry can still be redeemed within the server's grace.
_ZONE_LATE_TAG_LOOKUP = 5.0

# Reads left running in the background (a sent withdrawal's search start), referenced
# until they finish.
_ZONE_BACKGROUND_READS: set[asyncio.Future[None]] = set()
# Seconds a retry's lookup of a withdrawal's Zone receipt may take before the sender
# tag derivation falls back to the last known block (at most half its own deadline).
_ZONE_RECEIPT_REFRESH_TIMEOUT = 2.0


@dataclass(frozen=True, slots=True)
class _ZoneWithdrawal:
    """A sent Zone withdrawal: its sender tag when the receipt carried it, and what
    derives it otherwise (mppx ``ZoneWithdrawal``)."""

    # Hash of the Zone block that included the transaction, when its receipt named one.
    block_hash: str | None
    sender: str
    transaction_hash: str
    # ``None`` when a Zone RPC left the outbox's event out of the receipt.
    sender_tags: tuple[str, ...] | None


@dataclass
class _ZoneSend:
    """Whether a Zone withdrawal may have reached the Zone, so retrying could pay twice.

    ``wanted`` and ``on_submission`` are the push path's cancellation tracking:
    the withdrawal is not sent once every caller is gone, and its signed
    transaction is reported before it is sent.
    """

    sent: bool = False
    raw_tx: str | None = None
    tx_hash: str | None = None
    # Address the withdrawal is sent from, so its receipt can be read again later.
    sender: str | None = None
    wanted: Callable[[], bool] = lambda: True
    on_submission: Callable[[str], None] | None = None
    # First Tempo block its settlement search covered, so later searches start there.
    search_from: int | None = None
    # The Challenge the withdrawal pays, so a retry under a newly issued Challenge for
    # the same payment can resume it instead of withdrawing again.
    challenge: Challenge | None = None
    # Origin of the server that issued ``challenge``, or ``None`` when unknown.
    origin: str | None = None
    # What ``challenge`` asks to be paid (:func:`_zone_terms`), or ``None`` when it
    # can't be read, in which case no other Challenge resumes this withdrawal.
    terms: str | None = None
    # Whether its credential was returned after its Challenge expired. Only a retry of
    # that Challenge may get the credential again; until a server accepts it or its
    # redemption window ends, a Challenge with the same terms fails closed, since the
    # server may have redeemed or refused it (mppx). After that it is forgotten.
    redeemed_late: bool = False
    # Sender tag of a withdrawal whose credential was returned after its Challenge expired,
    # or that settled after its Challenge could no longer be redeemed.
    sender_tag: str | None = None
    # Whether it settled after its Challenge could no longer be redeemed, found by a caller
    # of another origin. It is then kept only until the origin that issued its Challenge
    # learns its sender tag; every other caller pays afresh.
    settled_late: bool = False
    # Whether a caller with other terms that couldn't resume it found it settled, and was
    # told so. Its report, with the sender tag kept in ``sender_tag``, then waits with no
    # time limit for a caller of the origin that issued its Challenge; any other caller
    # pays afresh.
    settled_found: bool = False
    # For a withdrawal whose receipt left the outbox's event out: whether a derivation
    # of its sender tags started (the first uses the send's receipt, later ones look the
    # receipt up again), and the hash of the last Zone block whose tags were derived,
    # with those tags. The two are replaced together, only after the new block's tags are
    # derived, so a failed read keeps the last derived ones. A retry reuses them while the
    # transaction's receipt still names that block, so it looks the settlement up without
    # reading the outbox again.
    derivation_started: bool = False
    derived_sender_tags: tuple[str, tuple[str, ...]] | None = None
    # Order in which derivations learned their block: ``observations`` counts the blocks
    # a receipt named, and ``derived_observation`` is the number of the newest one whose
    # tags ``derived_sender_tags`` holds or confirmed. A derivation keeps its tags only if
    # no derivation that learned its block later kept others, so the most recently
    # observed block wins however the reads interleave.
    observations: int = 0
    derived_observation: int = 0
    # The block a receipt named most recently, with its observation number, kept even
    # when reading its outbox failed, so a later lookup that proves nothing retries it.
    observed_block: tuple[str, int] | None = None
    # IDs of the newly issued Challenges that resumed this withdrawal. A later attempt
    # for one of them is the same request, even while it waits on the withdrawal itself.
    resumed_by: set[str] = field(default_factory=lambda: set[str]())
    # When (``time.time()``) a withdrawal whose Challenge can no longer be redeemed was
    # first found with its outcome unknown, or settled late, or ``None``. It keeps
    # blocking its terms for :data:`_zones.REDEMPTION_GRACE` after that, then is
    # forgotten so the terms pay again: a withdrawal that never lands must not block them
    # for the life of the method (mpp-rs).
    held_since: float | None = None
    # When (``time.time()``) a Challenge with other terms first found this withdrawal
    # unresolved after its own Challenge could no longer be redeemed, or ``None``. It
    # holds other terms back for :data:`_zones.REDEMPTION_GRACE` after that, so a route
    # whose price changes per request isn't blocked for the life of the method. Only the
    # other-terms lookup reads it: the withdrawal is kept, and its own terms keep failing
    # closed until its outcome is known.
    other_terms_since: float | None = None


@dataclass
class TempoMethod:
    """Tempo payment method implementation.

    Handles client-side credential creation for Tempo payments. Create it with
    :func:`charge`, which wraps it in a client method.
    """

    name: str = "tempo"
    account: TempoAccount | None = None
    fee_payer: TempoAccount | None = None
    root_account: str | None = None
    rpc_url: str = RPC_URL
    chain_id: int | None = None
    currency: str | None = None
    recipient: str | None = None
    decimals: int = 6
    client_id: str | None = None
    # Accepted currencies in offer order. With more than one, servers issue one
    # charge offer per currency unless a request overrides ``currency``.
    currencies: tuple[str, ...] = field(default=(), kw_only=True)
    # Server-side local fee sponsorship: the token the fee payer pays gas in,
    # and the tokens it may select. ``None`` selects defaults at broadcast.
    fee_token: str | None = field(default=None, kw_only=True)
    allowed_fee_tokens: tuple[str, ...] | None = field(default=None, kw_only=True)
    # Client-side: the token the payer pays an unsponsored transaction's fee in.
    # ``None`` selects it from the charge currency and balances.
    payer_fee_token: str | None = field(default=None, kw_only=True)
    # Independent payer-owned limits; RPC quotes never override these budgets.
    payer_fee_policy: Mapping[str, int] | None = field(default=None, kw_only=True)
    # Client-side charge policy. ``max_atomic_amount`` is in base units;
    # ``max_amount`` is in token units and requires ``max_amount_decimals``.
    # Caps are validated at construction and read on every check. ``None``
    # disables a check.
    max_atomic_amount: int | str | None = field(default=None, kw_only=True)
    max_amount: str | Decimal | None = field(default=None, kw_only=True)
    max_amount_decimals: int | None = field(default=None, kw_only=True)
    expected_recipients: tuple[str, ...] | None = field(default=None, kw_only=True)
    # Chains a client may pay on. ``None`` allows any chain; empty rejects all.
    allowed_chain_ids: Sequence[int] | None = field(default=None, kw_only=True)
    # Buy the charge currency through the stablecoin DEX when the payer lacks
    # it. ``None`` disables auto-swap.
    auto_swap: AutoSwap | None = field(default=None, kw_only=True)
    # Settlement mode to use. ``None`` pulls when the challenge allows it, else
    # uses its first supported mode; an explicit mode it does not support fails.
    mode: ChargeMode | None = field(default=None, kw_only=True)
    # Client-side: the httpx client every RPC call goes through, owned by the
    # caller. Set default headers on it, such as a Tempo API key in
    # ``tempo-api-key``. None opens a client per call.
    http_client: httpx.AsyncClient | None = field(default=None, kw_only=True, repr=False)
    # Pays from this Zone's balance when a challenge accepts it (``methodDetails.zones``).
    zone: Zone | None = field(default=None, kw_only=True)
    # Zone withdrawals by challenge, kept after a failed wait so a retry resumes
    # waiting instead of withdrawing again.
    _zone_withdrawals: dict[str, tuple[asyncio.Task[_ZoneWithdrawal], _ZoneSend]] = field(
        default_factory=dict[str, tuple[asyncio.Task[_ZoneWithdrawal], _ZoneSend]],
        init=False,
        repr=False,
    )
    _zone_chain_id: int | None = field(default=None, init=False, repr=False)
    _cached_chain_ids: dict[str, int] = field(
        default_factory=dict[str, int], init=False, repr=False
    )
    _chain_id_explicit: bool = field(default=False, init=False, repr=False)
    _currency_explicit: bool = field(default=True, init=False, repr=False)
    _chain_id_lock: asyncio.Lock | None = field(default=None, init=False, repr=False)
    _rpc_url_explicit: bool = field(default=False, init=False, repr=False)
    # Set only by :func:`charge` built with neither ``chain_id`` nor ``rpc_url``: the
    # client then pays on the chain each challenge names, as mppx does. A
    # directly constructed method stays pinned to its own chain.
    _follow_challenge_chain: bool = field(default=False, init=False, repr=False)
    _signing: dict[tuple[str, str], tuple[asyncio.Task[Credential], list[str]]] = field(
        default_factory=dict[tuple[str, str], tuple[asyncio.Task[Credential], list[str]]],
        init=False,
        repr=False,
    )
    # Callers still awaiting each in-flight signing: a push payment is not
    # broadcast once every caller has been cancelled.
    _signing_waiters: dict[tuple[str, str], int] = field(
        default_factory=dict[tuple[str, str], int], init=False, repr=False
    )

    @property
    def _rpc(self) -> dict[str, Any]:
        """Keyword arguments routing an RPC helper call through ``http_client``."""
        return {} if self.http_client is None else {"client": self.http_client}

    def __post_init__(self) -> None:
        """Validate charge policy at construction."""
        self._amount_caps()
        if self.payer_fee_policy is not None:
            self.payer_fee_policy = dict(self.payer_fee_policy)
            for key, value in self.payer_fee_policy.items():
                if key not in {"max_fee_per_gas", "max_priority_fee_per_gas", "max_total_fee"}:
                    raise ValueError(f"Unknown payer fee policy field: {key}")
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    raise ValueError(f"Payer fee policy {key} must be a non-negative integer")
        if self.mode not in (None, "push", "pull"):
            raise ValueError(f"Invalid Tempo charge mode: {self.mode!r}")
        if self.allowed_chain_ids is not None:
            if isinstance(self.allowed_chain_ids, (str, bytes)):
                raise ValueError("allowed_chain_ids must be a sequence of chain IDs")
            self.allowed_chain_ids = tuple(self.allowed_chain_ids)
            for chain_id in self.allowed_chain_ids:
                if not isinstance(chain_id, int) or isinstance(chain_id, bool):
                    raise ValueError(f"Invalid Tempo chain ID: {chain_id!r}")

    def _amount_caps(self) -> tuple[int | None, int | None]:
        """Return ``(max_atomic_amount, max_amount)`` in base units from the current fields."""
        max_atomic = (
            None
            if self.max_atomic_amount is None
            else _parse_max_atomic_amount(self.max_atomic_amount)
        )
        max_token = None
        if self.max_amount is not None:
            if self.max_amount_decimals is None:
                raise ValueError("Tempo charge max_amount requires max_amount_decimals.")
            max_token = _parse_max_amount(self.max_amount, self.max_amount_decimals)
        if (max_atomic is not None or max_token is not None) and not self._pinned_currencies():
            raise ValueError(_CAPS_REQUIRE_CURRENCY_PIN)
        return max_atomic, max_token

    def _pinned_currencies(self) -> tuple[str, ...]:
        """Return the currencies the client explicitly pinned, or ``()``."""
        if not self._currency_explicit:
            return ()
        if self.currencies:
            return self.currencies
        return () if self.currency is None else (self.currency,)

    async def _get_chain_id(self, rpc_url: str) -> int:
        """Fetch the chain ID once per RPC URL and reuse it for later requests."""
        cached = self._cached_chain_ids.get(rpc_url)
        if cached is not None:
            return cached

        if self._chain_id_lock is None:
            self._chain_id_lock = asyncio.Lock()

        async with self._chain_id_lock:
            cached = self._cached_chain_ids.get(rpc_url)
            if cached is not None:
                return cached

            chain_id_hex = await _rpc_call(rpc_url, "eth_chainId", [], **self._rpc)
            chain_id = int(chain_id_hex, 16)
            self._cached_chain_ids[rpc_url] = chain_id
            return chain_id

    async def _resolve_expected_chain_id(self) -> int | None:
        """Return the chain ID pinned by local client configuration.

        A client may pin the chain explicitly via ``chain_id`` or implicitly by
        supplying a custom ``rpc_url``. In the latter case, trust the chain
        reported by that RPC instead of the server challenge.
        """
        if self._rpc_url_explicit and not self._chain_id_explicit:
            return await self._get_chain_id(self.rpc_url)
        if self._follow_challenge_chain:
            # As mppx: an unpinned client pays on the chain the challenge names.
            return None
        if self.chain_id is not None:
            return self.chain_id
        if self.rpc_url:
            return await self._get_chain_id(self.rpc_url)
        return None

    def _known_expected_chain_id(self) -> int | None:
        """Return the chain ID pin when it is known without an RPC call.

        Mirrors :meth:`_resolve_expected_chain_id`, reading an RPC-reported
        chain ID only once it has been cached.
        """
        if self._rpc_url_explicit and not self._chain_id_explicit:
            return self._cached_chain_ids.get(self.rpc_url)
        if self._follow_challenge_chain:
            return None
        if self.chain_id is not None:
            return self.chain_id
        return self._cached_chain_ids.get(self.rpc_url)

    def _supported_fee_tokens(self, chain_id: int) -> tuple[str, ...]:
        """Fee tokens a swapping payer may pay gas in, in preference order."""
        if self.root_account:
            return access_key_fee_tokens(chain_id)
        return fee_tokens_for_chain(chain_id)

    async def _resolve_supported_fee_token(
        self,
        *,
        account: str,
        chain_id: int,
        rpc_url: str,
        required_balance: int,
        reserved: dict[str, int] | None = None,
    ) -> str:
        """Return a stablecoin that can cover the transaction fee.

        ``reserved`` maps lowercase token addresses to balance the transaction's
        calls already spend, which is not available for fees. An access key
        tries only :func:`access_key_fee_tokens`, since its spending limits may
        not cover OUSD.
        """
        for token in self._supported_fee_tokens(chain_id):
            spent = (reserved or {}).get(token.lower(), 0)
            try:
                balance = await _tip20_balance(rpc_url, token, account, **self._rpc)
                if balance - spent >= required_balance:
                    return token
            except Exception:
                continue
        raise TransactionError("Charges require a funded supported stablecoin for transaction fees")

    async def _access_key_limits(
        self, rpc_url: str, tokens: Sequence[str], *, strict: bool = False
    ) -> dict[str, int] | None:
        """Return the signing access key's remaining spending limit per lowercase token.

        Returns ``None`` without an access key, when the key does not enforce
        limits, or when the key cannot be read and ``strict`` is false. Leaves
        out tokens whose limit cannot be read.

        Raises:
            Exception: When ``strict`` and the key cannot be read.
        """
        if self.root_account is None or self.account is None:
            return None
        owner, key_id = self.root_account, self.account.address
        try:
            info = await _rpc_call(
                rpc_url,
                "eth_call",
                [
                    {
                        "to": _ACCOUNT_KEYCHAIN,
                        "data": "0x" + _GET_KEY_SELECTOR + _abi_words(owner, key_id),
                    },
                    "latest",
                ],
                **self._rpc,
            )
            # KeyInfo(signatureType, keyId, expiry, enforceLimits, isRevoked)
            words = str(info).removeprefix("0x")
            if len(words) < 320:
                raise ValueError("getKey returned a malformed result")
            if int(words[192:256], 16) == 0:
                return None
        except Exception:
            if strict:
                raise
            return None
        unique = list(dict.fromkeys(token.lower() for token in tokens))
        limits = await asyncio.gather(
            *(
                _rpc_call(
                    rpc_url,
                    "eth_call",
                    [
                        {
                            "to": _ACCOUNT_KEYCHAIN,
                            "data": "0x"
                            + _GET_REMAINING_LIMIT_SELECTOR
                            + _abi_words(owner, key_id, token),
                        },
                        "latest",
                    ],
                    **self._rpc,
                )
                for token in unique
            ),
            return_exceptions=True,
        )
        result: dict[str, int] = {}
        for token, limit in zip(unique, limits, strict=True):
            try:
                result[token] = int(str(limit), 16)
            except ValueError:
                continue
        return result

    async def _find_machine_token_route(
        self,
        *,
        account: str,
        amount: int,
        currency: str,
        recipient: str,
        memo: str | None,
        rpc_url: str,
    ) -> _machine_token.Route | None:
        """Return the machine-token route when ``account`` holds enough MACH and it simulates.

        As mppx's ``findRoute``, the route is optional: any failure falls back to the
        direct payment.
        """
        try:
            route = _machine_token.get_route(
                chain_id=await self._get_chain_id(rpc_url),
                currency=currency,
                amount=amount,
                recipient=recipient,
                memo=memo,
            )
            if route is None:
                return None
            token = route.calls[0][0]
            if await _tip20_balance(rpc_url, token, account, **self._rpc) < amount:
                return None
            batch = [{"to": to, "value": "0x0", "data": data} for to, data in route.calls]
            await _rpc_call(
                rpc_url,
                "eth_estimateGas",
                [{"from": account, "calls": batch}, "latest"],
                **self._rpc,
            )
        except Exception:
            return None
        return route

    async def _find_swap_calls(
        self,
        *,
        account: str,
        amount_out: int,
        token_out: str,
        rpc_url: str,
        fee_headroom: int = 0,
        token_in: str | None = None,
        key_limits: Mapping[str, int] | None = None,
    ) -> tuple[list[tuple[str, str]], dict[str, int]]:
        """Return ``(to, data)`` approve and swap calls that top ``token_out`` up to ``amount_out``.

        See :func:`_find_auto_swap_calls`. With ``expected_recipients``, only buys
        a currency the client pinned or listed as a fallback.
        """
        assert self.auto_swap is not None
        trusted = (
            None
            if self.expected_recipients is None
            else (*self._pinned_currencies(), *self.auto_swap.currencies())
        )
        return await _find_auto_swap_calls(
            self.auto_swap,
            account=account,
            amount_out=amount_out,
            token_out=token_out,
            rpc_url=rpc_url,
            fee_headroom=fee_headroom,
            token_in=token_in,
            trusted_currencies=trusted,
            client=self.http_client,
            key_limits=key_limits,
        )

    def _check_charge_policy(self, request: dict[str, Any], expected_chain_id: int | None) -> None:
        """Reject a challenge whose chain, recipients, amount or split memos violate the policy.

        Runs during challenge selection and again before signing.
        """
        challenge_chain_id = _challenge_chain_id(request)
        if (
            expected_chain_id is not None
            and challenge_chain_id is not None
            and challenge_chain_id != expected_chain_id
        ):
            raise ValueError(
                f"Challenge requests chain ID {challenge_chain_id}, "
                f"but client is restricted to {expected_chain_id}"
            )
        # A challenge without a chain is paid on the pinned chain or, unpinned,
        # the configured default (mainnet), which the allowlist must also admit.
        # A chain pinned only by a custom rpc_url is unknown until its RPC is asked;
        # signing resolves it first and checks again.
        rpc_pinned = self._rpc_url_explicit and not self._chain_id_explicit
        self._check_allowed_chain_id(
            challenge_chain_id
            if challenge_chain_id is not None
            else expected_chain_id
            if expected_chain_id is not None
            else None
            if rpc_pinned
            else self.chain_id
        )
        _check_recipient_addresses(request)
        self._check_expected_recipients(request)
        self._check_amount_caps(request)
        from mpp.methods.tempo.schemas import reject_fixed_attribution_memos

        reject_fixed_attribution_memos(request)

    def _check_allowed_chain_id(self, chain_id: int | None) -> None:
        """Reject a payment chain outside ``allowed_chain_ids``.

        An unknown chain is only rejected by an empty allowlist; signing
        always resolves the chain first, so it is checked again then.
        """
        allowed = self.allowed_chain_ids
        if allowed is None:
            return
        if not allowed or (chain_id is not None and chain_id not in allowed):
            raise ValueError(
                f"Chain ID not allowed: {chain_id if chain_id is not None else 'unknown'}"
            )

    def _check_amount_caps(self, request: dict[str, Any]) -> None:
        """Reject a challenge above either cap or outside the pinned currencies.

        The caps bound ``amount`` (base units, splits included) and only apply to
        currencies the client pinned, so their value is fixed by the client.
        """
        max_atomic, max_token = self._amount_caps()
        if max_atomic is None and max_token is None:
            return
        currency = request.get("currency")
        pinned = {pinned.lower() for pinned in self._pinned_currencies()}
        if not isinstance(currency, str) or currency.lower() not in pinned:
            raise ValueError(
                f"Challenge requests currency {currency!r}, "
                "which is not a currency the client pinned for its amount caps"
            )
        try:
            amount = int(request["amount"])
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError("Challenge amount must be an integer in base units") from error
        if max_atomic is not None and amount > max_atomic:
            raise ValueError("Tempo charge amount exceeds max_atomic_amount.")
        if max_token is not None and amount > max_token:
            raise ValueError("Tempo charge amount exceeds max_amount.")

    def _check_expected_recipients(self, request: dict[str, Any]) -> None:
        """Reject a primary or split recipient outside ``expected_recipients``."""
        if self.expected_recipients is not None:
            allowed = {recipient.lower() for recipient in self.expected_recipients}
            recipient = request.get("recipient")
            if not isinstance(recipient, str) or recipient.lower() not in allowed:
                raise ValueError(
                    f"Challenge requests recipient {recipient!r}, "
                    "which is not in the client's expected recipients"
                )
            method_details = request.get("methodDetails")
            splits = method_details.get("splits") if is_dict(method_details) else None
            for split in splits or ():
                split_recipient = split.get("recipient") if is_dict(split) else None
                if not isinstance(split_recipient, str) or split_recipient.lower() not in allowed:
                    raise ValueError(
                        f"Challenge requests split recipient {split_recipient!r}, "
                        "which is not in the client's expected recipients"
                    )

    def can_handle_challenge(self, challenge: Challenge, *, origin: str | None = None) -> bool:
        """Return whether a challenge passes the client's chain, recipient and amount policy.

        Used during challenge selection so an offer this client would reject is
        skipped in favour of one it will pay. A chain pinned only by a custom
        ``rpc_url`` is checked here once its chain ID is cached;
        ``create_credential`` always re-checks before signing. ``origin`` is the
        origin of the request that received the challenge, when known, as for
        :meth:`create_credential`.
        """
        return self._can_handle(challenge, origin=origin, any_origin=False)

    def _can_handle(self, challenge: Challenge, *, origin: str | None, any_origin: bool) -> bool:
        return self._rejection_reason(challenge, origin=origin, any_origin=any_origin) is None

    def _rejection_reason(
        self, challenge: Challenge, *, origin: str | None, any_origin: bool
    ) -> str | None:
        """Why the client's policy rejects a challenge, or ``None`` when it accepts it."""
        try:
            self._check_charge_policy(challenge.request, self._known_expected_chain_id())
            self._rpc_url_for(challenge.request)
            # A zero amount pays with a proof, whatever the modes; otherwise an
            # offer whose supportedModes exclude this client's mode is skipped.
            if str(challenge.request.get("amount")) != "0":
                details = challenge.request.get("methodDetails")
                zone_may_pay = self._zone_may_pay(challenge, origin=origin, any_origin=any_origin)
                self._resolve_mode(details, zone_may_pay=zone_may_pay)
        except ValueError as error:
            return str(error)
        return None

    def _pinned(self) -> bool:
        return not self._follow_challenge_chain

    def _rpc_url_for(self, request: dict[str, Any]) -> str:
        """The RPC to sign against: the configured one, or for an unpinned client the
        default RPC of the challenge's chain (an unknown chain needs an explicit rpc_url)."""
        chain_id = _challenge_chain_id(request)
        if self._pinned() or chain_id is None or chain_id == self.chain_id:
            return self.rpc_url
        return rpc_url_for_chain(chain_id)

    async def create_credential(
        self, challenge: Challenge, *, origin: str | None = None
    ) -> Credential:
        """Create a credential to satisfy the given challenge.

        For the charge intent, this builds and signs a TempoTransaction (type 0x76)
        using an expiring nonce. Sponsored charges carry a fee payer placeholder
        for the server or fee payer service to co-sign before broadcast. In push
        mode the client broadcasts the transaction itself and sends its hash. A
        zero-amount charge is paid with a signed EIP-712 proof instead.

        Concurrent calls for the same challenge and signer share one in-flight
        signing. Once it settles, a later call signs afresh.

        Args:
            challenge: The payment challenge from the server.
            origin: Origin of the server that issued ``challenge`` (such as
                ``"https://api.example.com"``), or ``None`` when unknown. A newly issued
                Challenge resumes a Zone withdrawal already paying the same terms only
                when it comes from the origin that issued the withdrawal's Challenge.

        Returns:
            A credential with the signed transaction.

        Raises:
            ValueError: If no account is configured, the intent is unsupported,
                or the challenge violates the client's chain, amount cap or
                ``expected_recipients`` policy.
            TransactionError: If transaction building fails.
        """
        assert_not_legacy_unicode_escaped(challenge)
        if self.account is None:
            raise ValueError("No account configured for signing")

        if challenge.intent != "charge":
            raise ValueError(f"Unsupported intent: {challenge.intent}")
        # Enforce client policy on every call, including ones joining a signing.
        self._check_charge_policy(challenge.request, await self._resolve_expected_chain_id())

        # Share an in-flight signing so concurrent calls for one challenge cannot
        # yield two independently settleable transactions. The key leaves out
        # ``origin``: calls for one Challenge from two origins must not each pay it.
        key = ((self.root_account or self.account.address).lower(), challenge.id)
        attempt = self._signing.get(key)
        if attempt is None:
            submitted: list[str] = []
            task = asyncio.ensure_future(
                self._create_credential(
                    challenge,
                    wanted=lambda: self._signing_waiters.get(key, 0) > 0,
                    on_submission=submitted.append,
                    origin=origin,
                )
            )
            self._signing[key] = (task, submitted)

            def finished(task: asyncio.Task[Credential]) -> None:
                self._signing.pop(key, None)
                if not task.cancelled():
                    task.exception()

            task.add_done_callback(finished)
        else:
            task, submitted = attempt
        self._signing_waiters[key] = self._signing_waiters.get(key, 0) + 1
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError as error:
            if submitted:
                from eth_hash.auto import keccak

                tx_hash = "0x" + keccak(bytes.fromhex(submitted[0].removeprefix("0x"))).hex()
                raise PaymentOutcomeUnknownError(
                    challenge, error, transaction_hash=tx_hash
                ) from error
            raise
        finally:
            remaining = self._signing_waiters[key] - 1
            if remaining:
                self._signing_waiters[key] = remaining
            else:
                del self._signing_waiters[key]

    async def _create_credential(
        self,
        challenge: Challenge,
        wanted: Callable[[], bool] = lambda: True,
        on_submission: Callable[[str], None] | None = None,
        origin: str | None = None,
    ) -> Credential:
        if self.account is None:
            raise ValueError("No account configured for signing")

        request = challenge.request
        expected_chain_id = await self._resolve_expected_chain_id()
        self._check_charge_policy(request, expected_chain_id)
        if expected_chain_id is None:
            expected_chain_id = _challenge_chain_id(request)
        if expected_chain_id is None:
            expected_chain_id = self.chain_id
        method_details = request.get("methodDetails", {})
        # When signing with an access key, the credential source is the
        # root account (the smart wallet), not the access key.
        source_address = self.root_account if self.root_account else self.account.address

        # Zero-amount: sign an EIP-712 proof instead of a transaction (mppx
        # tempo/client/Charge.ts), bound to the payer named in the source.
        if int(request["amount"]) == 0:
            from mpp.methods.tempo._proof import proof_source, sign_proof

            if expected_chain_id is None:
                expected_chain_id = await self._get_chain_id(self._rpc_url_for(request))
            signature = sign_proof(
                self.account,
                account=source_address,
                chain_id=expected_chain_id,
                challenge_id=challenge.id,
                realm=challenge.realm,
            )
            return Credential(
                challenge=challenge.to_echo(),
                payload={"type": "proof", "signature": signature},
                source=proof_source(source_address, expected_chain_id),
            )

        if self.zone is not None:
            zone_id = await self._zone_payment(challenge, expected_chain_id, origin)
            if zone_id is not None:
                # The settlement is read from this Tempo RPC, so confirm it serves the
                # pinned chain before withdrawing, as the Tempo path does before signing.
                _assert_rpc_chain_id(
                    await self._get_chain_id(self._rpc_url_for(request)), expected_chain_id
                )
                return await self._create_zone_credential(
                    challenge,
                    zone_id,
                    origin=origin,
                    wanted=wanted,
                    on_submission=on_submission,
                )
            # Not paid from the Zone (the offer names no Zone, or refuses push), yet it may
            # retry a payment a sent withdrawal already made: that withdrawal's outcome is
            # settled before anything is paid on Tempo (mppx).
            await self._reconcile_zone_withdrawals(
                challenge, origin=origin, wanted=wanted, on_submission=on_submission
            )

        # Only a Zone withdrawal already started may still be redeemed after expiry
        # (resumed above); never start a new payment for an expired challenge.
        if _zone_challenge_expired(challenge.expires):
            raise PaymentExpiredError(challenge.expires or "")

        mode = self._resolve_mode(method_details)
        use_fee_payer = (
            mode == "pull" and method_details.get("feePayer", False)
            if is_dict(method_details)
            else False
        )
        if use_fee_payer:
            _assert_sponsored_challenge_time_left(challenge.expires)

        server_memo = _server_memo(method_details)
        memo = (
            server_memo
            if server_memo is not None
            else encode_attribution(
                challenge_id=challenge.id,
                server_id=challenge.realm,
                client_id=self.client_id,
            )
        )

        splits = method_details.get("splits") if is_dict(method_details) else None

        rpc_url = self._rpc_url_for(request)
        raw_tx, chain_id = await self._build_tempo_transfer(
            amount=request["amount"],
            currency=request["currency"],
            recipient=request["recipient"],
            memo=memo,
            rpc_url=rpc_url,
            expected_chain_id=expected_chain_id,
            awaiting_fee_payer=use_fee_payer,
            splits=splits,
            expires=(
                _push_transaction_expiry(challenge.expires) if mode == "push" else challenge.expires
            ),
            machine_token_enabled=is_dict(method_details)
            and method_details.get("machineTokenEnabled") is True,
        )

        if mode == "push":
            # Every caller was cancelled while the transfer was built: a
            # broadcast now would pay with no one left to receive the hash.
            if not wanted():
                raise asyncio.CancelledError("Push payment cancelled before broadcast")
            _assert_credential_fits(
                Credential(
                    challenge=challenge.to_echo(),
                    payload={"type": "hash", "hash": _PLACEHOLDER_HASH},
                    source=f"did:pkh:eip155:{chain_id}:{source_address}",
                )
            )
            if on_submission is not None:
                on_submission(raw_tx)
            tx_hash = await _send_raw_transaction_sync(rpc_url, raw_tx, challenge, **self._rpc)
            return Credential(
                challenge=challenge.to_echo(),
                payload={"type": "hash", "hash": tx_hash},
                source=f"did:pkh:eip155:{chain_id}:{source_address}",
            )

        return Credential(
            challenge=challenge.to_echo(),
            payload={"type": "transaction", "signature": raw_tx},
            source=f"did:pkh:eip155:{chain_id}:{source_address}",
        )

    def _zone_may_pay(
        self, challenge: Challenge, *, origin: str | None = None, any_origin: bool = False
    ) -> bool:
        """Whether this client's Zone may pay the offer, judged without network calls.

        Mirrors the checks in ``_zone_payment``, so selection keeps an offer only a
        Zone withdrawal (a ``zone`` credential, not a pushed hash) pays. Checks that
        need the Zone's chain ID (its allowlist entry and parent chain) apply once it is
        configured or cached; until then the offer may be payable.
        """
        zone = self.zone
        method_details = challenge.request.get("methodDetails")
        if zone is None or not is_dict(method_details):
            return False
        accepted = method_details.get("zones")
        if accepted is None or _has_server_memo(method_details):
            return False
        advertised = method_details.get("supportedModes")
        supported = advertised if is_list(advertised) else ["pull", "push"]
        if (
            "push" not in supported
            or self.mode not in (None, "push")
            or method_details.get("splits")
        ):
            return False
        zone_chain_id = zone.chain_id if zone.chain_id is not None else self._zone_chain_id
        zone_id = zone.zone_id
        if zone_id is None and zone_chain_id is not None:
            try:
                zone_id = _zones.id_from_chain_id(zone_chain_id)
            except ValueError:
                return False
        parent_chain_id = zone.parent_chain_id
        if parent_chain_id is None and zone_chain_id is not None:
            parent_chain_id = _zones.parent_chain_id_from_chain_id(zone_chain_id)
        chain_id = self._known_expected_chain_id()
        if chain_id is None and not (self._rpc_url_explicit and not self._chain_id_explicit):
            chain_id = _challenge_chain_id(challenge.request)
            if chain_id is None:
                chain_id = self.chain_id
        if parent_chain_id is not None and chain_id is not None and parent_chain_id != chain_id:
            return False
        if zone_id is None:
            return True
        if not _zones.is_accepted(accepted, zone_id):
            return False
        if not challenge.expires:
            return False
        try:
            # Only a withdrawal for this offer's own terms counts: one for other terms
            # holds a Challenge back, which never makes it payable (mpp-rs).
            # Looked up for the request's origin, as credential creation does: one kept
            # settled for its issuing origin counts only for that origin (or, with
            # ``any_origin``, for whichever origin asks).
            started = (
                self._find_zone_withdrawal(
                    challenge, zone_id, origin=origin, other_terms=False, any_origin=any_origin
                )
                is not None
            )
        except ZoneSettlementPendingError:
            # Credential creation surfaces the pending withdrawal for this offer.
            return True
        return started or _zone_settles_before_expiry(challenge.expires, zone.settlement_timeout)

    def _resolve_mode(self, method_details: Any, *, zone_may_pay: bool = False) -> ChargeMode:
        """Pick push or pull from the challenge's ``supportedModes`` (both when absent).

        As mppx, an explicit ``mode`` the challenge does not support fails, and a
        local account prefers pull. A challenge that sets ``methodDetails.memo``
        is always paid by pull: servers refuse a pushed payment for it. A sponsored
        (``feePayer``) challenge is paid by pull on Tempo; ``zone_may_pay`` lets
        selection keep it for a Zone withdrawal, which is not a pushed hash.
        """
        advertised = method_details.get("supportedModes") if is_dict(method_details) else None
        supported: list[ChargeMode] = (
            [mode for mode in advertised if mode in ("push", "pull")]
            if is_list(advertised)
            else ["pull", "push"]
        )
        if not supported:
            raise ValueError("Challenge supportedModes names no known mode.")
        server_memo = _has_server_memo(method_details)
        fee_payer = method_details.get("feePayer") if is_dict(method_details) else None
        # A verifier may coerce a non-boolean, so whether the charge is sponsored is unclear.
        if fee_payer is not None and not isinstance(fee_payer, bool):
            raise ValueError("Challenge feePayer must be a boolean.")
        # A sponsored charge can't be paid with a pushed hash credential (req-tempo-charge-031).
        if fee_payer is True and not zone_may_pay:
            if "pull" not in supported:
                raise ValueError("A sponsored (feePayer) challenge must support pull mode.")
            if self.mode == "push":
                raise ValueError("Push mode is not supported for a sponsored (feePayer) challenge.")
            return "pull"
        if self.mode is not None:
            # The memo rule comes first, so an explicit push says why it is refused
            # whatever the challenge's supportedModes list (as mppx).
            if server_memo and self.mode == "push":
                raise ValueError("Push mode is not supported for a challenge with a memo.")
            if self.mode not in supported:
                raise ValueError(f"Challenge does not support {self.mode} mode.")
            return self.mode
        if server_memo and "pull" not in supported:
            raise ValueError("Challenge has a memo but does not support pull mode.")
        return "pull" if "pull" in supported else supported[0]

    def transaction_hash(self, credential: Credential) -> str | None:
        """Return the on-chain hash of a credential's signed 0x76 transaction.

        Returns ``None`` unless the payload decodes as a sender-signed 0x76
        transaction. Sponsored (0x78 fee payer envelope) transactions return
        ``None`` because their final hash depends on the fee payer's co-signature.
        """
        from eth_hash.auto import keccak

        from mpp.methods.tempo import _rlp as rlp

        payload = credential.payload
        if payload.get("type") in ("hash", "zone"):
            tx_hash = payload.get("hash")
            return tx_hash if isinstance(tx_hash, str) else None
        raw_tx = payload.get("signature")
        if payload.get("type") != "transaction" or not isinstance(raw_tx, str):
            return None
        try:
            tx_bytes = bytes.fromhex(raw_tx.removeprefix("0x"))
            fields = rlp.decode(tx_bytes[1:]) if tx_bytes[:1] == b"\x76" else None
        except (ValueError, rlp.DecodingError):
            return None
        # 0x76 || rlp([13 body fields, key_authorization?, sender_signature])
        if (
            not is_list(fields)
            or len(fields) not in (14, 15)
            or not is_list(fields[4])
            or not fields[4]
            or not isinstance(fields[-1], bytes)
            or not fields[-1]
        ):
            return None
        return "0x" + keccak(tx_bytes).hex()

    async def _build_tempo_transfer(
        self,
        amount: str,
        currency: str,
        recipient: str,
        memo: str | None = None,
        rpc_url: str | None = None,
        expected_chain_id: int | None = None,
        awaiting_fee_payer: bool = False,
        splits: list[dict[str, Any]] | None = None,
        expires: str | None = None,
        machine_token_enabled: bool = False,
    ) -> tuple[str, int]:
        """Build a client-signed Tempo transaction.

        Creates a TempoTransaction (type 0x76). As mppx, an ordinary charge
        pays its fee in the payer's fee-token preference, else in the charge
        currency when it is a supported fee token whose balance covers the
        payment plus the default gas budget, else in the first other supported
        fee token covering that budget; any other currency leaves the fee token
        to the chain. An access key pays the fee in the charge currency when it
        is a supported fee token, else leaves it to the chain. MACH charges pay
        the fee in the first supported stablecoin whose balance left after any
        swap covers the gas (pathUSD first for an access key), because MACH
        cannot pay transaction fees.

        Always uses an expiring nonce (nonce_key=U256::MAX, nonce=0) with a
        short ``valid_before`` window for replay protection, so concurrent
        charges from one key never contend for a sequential nonce.

        When ``awaiting_fee_payer`` is True, the transaction is built with
        a fee payer placeholder so a sponsoring service can co-sign it
        before broadcast.

        Args:
            amount: Transfer amount as string.
            currency: TIP-20 token contract address.
            recipient: Recipient address.
            memo: Optional 32-byte memo (hex string) for transferWithMemo.
            rpc_url: RPC URL to use. Defaults to ``self.rpc_url``.
            expected_chain_id: If set, verify the RPC reports this chain ID.
            awaiting_fee_payer: If True, build for fee payer sponsorship.
            expires: Challenge expiry (ISO 8601). Caps ``valid_before``.
            machine_token_enabled: The challenge enables machine-token payments: a payer
                holding enough MACH pays through the first-party swapper instead.

        Returns:
            Tuple of (raw signed transaction hex, chain ID).

        Raises:
            TransactionError: If the RPC's chain ID doesn't match expected.
        """
        # pytempo ships no type information.
        from pytempo import Call, TempoTransaction  # pyright: ignore[reportMissingTypeStubs]

        if self.account is None:
            raise ValueError("No account configured")

        resolved_rpc = rpc_url or self.rpc_url

        gas_estimate_data: str | None = None

        if splits:
            from mpp.methods.tempo.intents import get_transfers
            from mpp.methods.tempo.schemas import Split as SplitModel

            parsed_splits = [SplitModel(**s) for s in splits]
            transfer_list = get_transfers(int(amount), recipient, memo, parsed_splits)
            call_list: list[Call] = []
            for t in transfer_list:
                transfer_memo = "0x" + t.memo.hex() if t.memo is not None else None
                if transfer_memo is not None:
                    td = self._encode_transfer_with_memo(t.recipient, t.amount, transfer_memo)
                else:
                    td = self._encode_transfer(t.recipient, t.amount)
                call_list.append(Call.create(to=currency, value=0, data=td))
            calls_tuple = tuple(call_list)
        else:
            if memo:
                transfer_data = self._encode_transfer_with_memo(recipient, int(amount), memo)
            else:
                transfer_data = self._encode_transfer(recipient, int(amount))
            calls_tuple = (Call.create(to=currency, value=0, data=transfer_data),)
            gas_estimate_data = transfer_data

        # When using an access key, the root account (smart wallet) is the
        # sender, not the access key address.
        sender = self.root_account if self.root_account else self.account.address

        # An access key's spending limit may not cover a swap the root's balance
        # does: prefer swap currencies its limits cover.
        key_limits_read: list[dict[str, int] | None] = []

        async def find_swap_calls(**kwargs: Any) -> tuple[list[tuple[str, str]], dict[str, int]]:
            if self.root_account and self.auto_swap is not None:
                if not key_limits_read:
                    key_limits_read.append(
                        await self._access_key_limits(resolved_rpc, self.auto_swap.currencies())
                    )
                if key_limits_read[0] is not None:
                    kwargs["key_limits"] = key_limits_read[0]
            return await self._find_swap_calls(**kwargs)

        transfer_calls = calls_tuple
        swapping = False
        swap_calls: list[tuple[str, str]] = []
        swap_spent: dict[str, int] = {}
        # As mppx, try the machine-token route before any other funding.
        machine_route = (
            await self._find_machine_token_route(
                account=sender,
                amount=int(amount),
                currency=currency,
                recipient=recipient,
                memo=memo,
                rpc_url=resolved_rpc,
            )
            if machine_token_enabled and not splits
            else None
        )
        if machine_route is not None:
            calls_tuple = tuple(
                Call.create(to=to, value=0, data=data) for to, data in machine_route.calls
            )
        elif self.auto_swap is not None:
            swap_calls, swap_spent = await find_swap_calls(
                account=sender, amount_out=int(amount), token_out=currency, rpc_url=resolved_rpc
            )
            swapping = bool(swap_calls)
            calls_tuple = (
                *(Call.create(to=to, value=0, data=data) for to, data in swap_calls),
                *transfer_calls,
            )

        chain_id = await self._get_chain_id(resolved_rpc)
        gas_price = int(await _rpc_call(resolved_rpc, "eth_gasPrice", [], **self._rpc), 16)
        max_priority_fee_per_gas = gas_price
        payer_policy = _get_payer_policy(chain_id, self.payer_fee_policy)
        if not awaiting_fee_payer:
            if gas_price < 0 or gas_price > payer_policy.max_fee_per_gas:
                raise TransactionError("RPC gas-price quote exceeds payer fee policy")
            max_priority_fee_per_gas = min(gas_price, payer_policy.max_priority_fee_per_gas)

        _assert_rpc_chain_id(chain_id, expected_chain_id)

        if awaiting_fee_payer:
            # Keep sponsored envelopes inside the server's default policy.
            max_priority_fee_per_gas = min(gas_price, get_policy(chain_id).max_priority_fee_per_gas)

        # Name the signing access key so the node checks its spending limits, as viem does.
        key_id = self.account.address if self.root_account else None

        async def estimate_gas_limit(calls: tuple[Call, ...], swapping: bool) -> int:
            gas_limit = DEFAULT_GAS_LIMIT
            try:
                if swapping:
                    # Estimate the whole batch: the transfers alone run before the swap funds them.
                    batch = [
                        {
                            "to": "0x" + bytes(c.to).hex(),
                            "value": hex(c.value),
                            "data": "0x" + c.data.hex(),
                        }
                        for c in calls
                    ]
                    request: dict[str, Any] = {"from": sender, "calls": batch}
                    if key_id is not None:
                        request["keyId"] = key_id
                    estimated = int(
                        await _rpc_call(
                            resolved_rpc, "eth_estimateGas", [request, "latest"], **self._rpc
                        ),
                        16,
                    )
                    gas_limit = max(gas_limit, estimated + 5_000)
                elif splits:
                    total_estimated = 0
                    for c in calls:
                        total_estimated += await estimate_gas(
                            resolved_rpc, sender, currency, c.data.hex(), key_id=key_id, **self._rpc
                        )
                    gas_limit = max(gas_limit, total_estimated + 5_000 * len(calls))
                elif gas_estimate_data is not None:
                    estimated = await estimate_gas(
                        resolved_rpc,
                        sender,
                        currency,
                        gas_estimate_data,
                        key_id=key_id,
                        **self._rpc,
                    )
                    gas_limit = max(gas_limit, estimated + 5_000)
            except Exception as error:
                # The estimate simulates the calls as the signing key. A spending-limit or
                # balance revert there would also revert on chain, at the fee payer's cost when
                # sponsored, so stop before signing (mppx#1293). Other failures keep the default.
                mapped = simulation_error(
                    error, account=sender, access_key=key_id, chain_id=chain_id
                )
                if mapped is not None:
                    raise mapped from error
            return gas_limit

        def fee_requirement(gas_limit: int) -> int:
            return max(
                1,
                (gas_limit * gas_price + ATTODOLLARS_PER_MICRODOLLAR - 1)
                // ATTODOLLARS_PER_MICRODOLLAR,
            )

        gas_limit = await estimate_gas_limit(calls_tuple, swapping or machine_route is not None)

        fee_token: str | None = None
        if not awaiting_fee_payer and self.payer_fee_token is not None:
            # An explicit fee token, such as one an access key's spending limits
            # cover (mppx#1149). Sponsored transactions leave it to the fee payer.
            fee_token = self.payer_fee_token
            explicit = fee_token.lower()
            if swapping and (explicit == currency.lower() or swap_spent.get(explicit, 0) > 0):
                # The batch spends the fee token: keep the fee out of what it spends.
                required_balance = fee_requirement(gas_limit)
                fee_balance = await _tip20_balance(resolved_rpc, fee_token, sender, **self._rpc)
                if fee_balance - swap_spent.get(explicit, 0) < required_balance:
                    rebuilt: tuple[list[tuple[str, str]], dict[str, int]] | None = None
                    if explicit == currency.lower():
                        # The payment spends all the fee token the payer holds: buy the fee too.
                        rebuilt = await find_swap_calls(
                            account=sender,
                            amount_out=int(amount),
                            token_out=currency,
                            rpc_url=resolved_rpc,
                            fee_headroom=required_balance,
                        )
                    else:
                        # The fee token funds the swap: swap from another currency instead.
                        assert self.auto_swap is not None
                        for token_in in self.auto_swap.currencies():
                            if token_in.lower() in (explicit, currency.lower()):
                                continue
                            try:
                                rebuilt = await find_swap_calls(
                                    account=sender,
                                    amount_out=int(amount),
                                    token_out=currency,
                                    rpc_url=resolved_rpc,
                                    token_in=token_in,
                                )
                            except InsufficientFundsError:
                                continue
                            break
                    if rebuilt is None:
                        raise TransactionError(
                            "Charges require a funded fee token for transaction fees"
                        )
                    swap_calls, swap_spent = rebuilt
                    if not swap_calls:
                        # The currency balance rose since the first read: no swap is needed.
                        swap_spent = {currency.lower(): int(amount)}
                    calls_tuple = (
                        *(Call.create(to=to, value=0, data=data) for to, data in swap_calls),
                        *transfer_calls,
                    )
                    # The calls changed: size gas and the fee for the batch that is signed.
                    gas_limit = await estimate_gas_limit(calls_tuple, bool(swap_calls))
                    required_balance = fee_requirement(gas_limit)
                    fee_balance = await _tip20_balance(resolved_rpc, fee_token, sender, **self._rpc)
                    if fee_balance - swap_spent.get(explicit, 0) < required_balance:
                        raise TransactionError(
                            "Charges require a funded fee token for transaction fees"
                        )
        elif not awaiting_fee_payer:

            async def balance_of(token: str) -> int:
                return await _tip20_balance(resolved_rpc, token, sender, **self._rpc)

            async def user_token() -> str | None:
                return decode_user_token(
                    await _rpc_call(
                        resolved_rpc, "eth_call", [user_token_call(sender), "latest"], **self._rpc
                    )
                )

            if machine_route is not None or currency.lower() == MACH.lower():
                # As mppx: MACH cannot pay fees, so pay them in the first supported
                # stablecoin whose balance covers the gas. An access key's spending
                # limits may not cover OUSD, so it keeps the earlier order.

                async def unspent_balance_of(token: str) -> int:
                    # An auto-swap into MACH spends part of the balance: keep it out.
                    return await balance_of(token) - swap_spent.get(token.lower(), 0)

                fee_token = await resolve_fee_token(
                    access_key_fee_tokens(chain_id)
                    if self.root_account
                    else default_fee_tokens(chain_id),
                    unspent_balance_of,
                    fee_requirement(gas_limit) if gas_limit else DEFAULT_FEE_BUDGET,
                    min_balance_is_estimate=not gas_limit,
                )
            elif not swapping:
                # As mppx, a payer pays in the token the chain would pick, or in
                # another default fee token when the currency cannot also cover gas.
                # An access key pays gas in the charge currency when that covers the
                # amount plus gas, else in a funded access-key fee token its spending
                # limits cover, else in the currency.
                fee_token = (
                    await access_key_fee_token(
                        amount=int(amount),
                        balance_of=balance_of,
                        chain_id=chain_id,
                        currency=currency,
                        limits=lambda: self._access_key_limits(
                            resolved_rpc,
                            [currency, *access_key_fee_tokens(chain_id)],
                            strict=True,
                        ),
                    )
                    if self.root_account
                    else await payer_fee_token(
                        amount=int(amount),
                        balance_of=balance_of,
                        chain_id=chain_id,
                        currency=currency,
                        user_token=user_token,
                    )
                )
            else:
                # A swapping payer may not hold the currency before the swap, so
                # it pays fees in a funded supported stablecoin.
                fee_token = currency
                required_balance = fee_requirement(gas_limit)
                try:
                    fee_token = await self._resolve_supported_fee_token(
                        account=sender,
                        chain_id=chain_id,
                        rpc_url=resolved_rpc,
                        required_balance=required_balance,
                        reserved=swap_spent,
                    )
                except TransactionError:
                    supported = self._supported_fee_tokens(chain_id)
                    if currency.lower() not in (t.lower() for t in supported):
                        raise
                    # The payment spends all the currency the payer holds: buy the fee too.
                    swap_calls, swap_spent = await find_swap_calls(
                        account=sender,
                        amount_out=int(amount),
                        token_out=currency,
                        rpc_url=resolved_rpc,
                        fee_headroom=required_balance,
                    )
                    calls_tuple = (
                        *(Call.create(to=to, value=0, data=data) for to, data in swap_calls),
                        *transfer_calls,
                    )
                    if not swap_calls:
                        # The currency balance rose since the first read: no swap is needed.
                        swap_spent = {currency.lower(): int(amount)}
                    else:
                        fee_token = await self._resolve_supported_fee_token(
                            account=sender,
                            chain_id=chain_id,
                            rpc_url=resolved_rpc,
                            required_balance=required_balance,
                            reserved=swap_spent,
                        )
                        if fee_token.lower() != currency.lower():
                            # The rebuild freed another fee token: buy only the payment from
                            # the same token_in, since the swap may not exceed the charge.
                            swap_calls, swap_spent = await find_swap_calls(
                                account=sender,
                                amount_out=int(amount),
                                token_out=currency,
                                rpc_url=resolved_rpc,
                                token_in=swap_calls[0][0],
                            )
                            if not swap_calls:
                                swap_spent = {currency.lower(): int(amount)}
                            calls_tuple = (
                                *(
                                    Call.create(to=to, value=0, data=data)
                                    for to, data in swap_calls
                                ),
                                *transfer_calls,
                            )
                    # The calls changed: size gas and the fee for the batch that is signed.
                    gas_limit = await estimate_gas_limit(calls_tuple, bool(swap_calls))
                    required_balance = fee_requirement(gas_limit)
                    fee_token = await self._resolve_supported_fee_token(
                        account=sender,
                        chain_id=chain_id,
                        rpc_url=resolved_rpc,
                        required_balance=required_balance,
                        reserved=swap_spent,
                    )

        # The swap's amountOut is its third word. The server rejects an output above
        # the charge, so a fee the held currency cannot pay fails before signing.
        if swap_calls and int(swap_calls[-1][1][138:202], 16) > int(amount):
            raise TransactionError(
                "Charges require a funded supported stablecoin for transaction fees"
            )

        if awaiting_fee_payer:
            # The RPC round trips above take time: check again immediately before
            # signing (mppx#1131). valid_before is set from the current time below,
            # capped at the challenge expiry, so it keeps at least as much validity
            # as the challenge and needs no separate check (mppx#1137).
            _assert_sponsored_challenge_time_left(expires)

        if not awaiting_fee_payer and gas_limit * gas_price > payer_policy.max_total_fee:
            raise TransactionError("Transaction exceeds payer total-fee budget")

        tx = TempoTransaction.create(
            chain_id=chain_id,
            gas_limit=gas_limit,
            max_fee_per_gas=gas_price,
            max_priority_fee_per_gas=max_priority_fee_per_gas,
            nonce=0,
            nonce_key=EXPIRING_NONCE_KEY,
            fee_token=fee_token,
            awaiting_fee_payer=awaiting_fee_payer,
            # Set after the RPC round trips above, just before signing.
            valid_before=_expiring_valid_before(expires),
            calls=calls_tuple,
        )

        if self.root_account:
            # pytempo ships no type information.
            from pytempo import sign_tx_access_key  # pyright: ignore[reportMissingTypeStubs]

            signed_tx = sign_tx_access_key(tx, self.account.private_key, self.root_account)
        else:
            signed_tx = tx.sign(self.account.private_key)

        if awaiting_fee_payer:
            from mpp.methods.tempo.fee_payer_envelope import encode_fee_payer_envelope

            return "0x" + encode_fee_payer_envelope(signed_tx).hex(), chain_id

        return "0x" + signed_tx.encode().hex(), chain_id

    async def _get_zone_chain_id(self, zone: Zone) -> int:
        """Return the Zone's chain ID: configured, or read once from its RPC."""
        if zone.chain_id is not None:
            return zone.chain_id
        if self._zone_chain_id is None:
            kwargs = {} if zone.http_client is None else {"client": zone.http_client}
            chain_id = int(await _rpc_call(zone.rpc_url, "eth_chainId", [], **kwargs), 16)
            _assert_zone_chain(zone.zone_id, chain_id)
            self._zone_chain_id = chain_id
        return self._zone_chain_id

    async def spending_fee(self, challenge: Challenge, origin: str | None = None) -> int:
        """Return what paying ``challenge`` costs on top of its amount: the Zone withdrawal fee
        when a Zone pays it, else 0.

        The client's spending options count it with the amount, and check again a withdrawal
        whose fee rose above the one they counted before it is sent.
        """
        request = challenge.request
        if self.zone is None or challenge.intent != "charge" or int(request["amount"]) == 0:
            return 0
        expected_chain_id = await self._resolve_expected_chain_id()
        if expected_chain_id is None:
            expected_chain_id = _challenge_chain_id(request)
        if expected_chain_id is None:
            expected_chain_id = self.chain_id
        try:
            zone_id = await self._zone_payment(
                challenge, expected_chain_id, origin, start_hold=False
            )
            if zone_id is None:
                return 0
            # Paying it resumes a withdrawal already sent, whose fee is already paid: it
            # spends nothing new, so a fee risen since (or a failed quote) never blocks it.
            # One past its Challenge's redemption that bounced or reverted is paid afresh,
            # and the spending options check that withdrawal's fee before it is sent.
            found = self._find_zone_withdrawal(challenge, zone_id, origin=origin, start_hold=False)
            if found is not None:
                return 0
        except ZoneSettlementPendingError:
            # Paying it resumes a withdrawal already sent, which raises the same.
            return 0
        return await self._zone_withdrawal_fee()

    async def _zone_withdrawal_fee(self) -> int:
        """Return the atomic fee the Zone outbox pulls on top of a withdrawal's amount."""
        assert self.zone is not None
        zone = self.zone
        rpc: dict[str, Any] = {} if zone.http_client is None else {"client": zone.http_client}
        fee_data = "0x" + _zones.CALCULATE_WITHDRAWAL_FEE_SELECTOR + _abi_words(0)
        return int(
            await _rpc_call(
                zone.rpc_url,
                "eth_call",
                [{"to": _zones.ZONE_OUTBOX, "data": fee_data}, "latest"],
                **rpc,
            ),
            16,
        )

    async def _zone_payment(
        self,
        challenge: Challenge,
        chain_id: int | None,
        origin: str | None = None,
        *,
        start_hold: bool = True,
    ) -> int | None:
        """Return the Zone ID to pay a challenge from, or ``None`` to pay on Tempo.

        As mppx, a Zone pays a positive push charge without splits on the Zone's
        parent chain when the challenge accepts it and the withdrawal can settle
        before the challenge expires (or is already under way).
        """
        zone = self.zone
        details = challenge.request.get("methodDetails")
        if zone is None or not is_dict(details) or details.get("zones") is None:
            return None
        # A Zone withdrawal is a push payment, which servers refuse for a challenge
        # with a memo.
        if _has_server_memo(details):
            return None
        # Parsed with the server's schema: a malformed field (such as an unknown
        # mode) fails the whole request there, so it is refused here rather than
        # read leniently and withdrawn for.
        parsed = _zones.parse_request(challenge.request).methodDetails
        accepted = parsed.zones
        supported = parsed.supportedModes or ["pull", "push"]
        if "push" not in supported or self.mode not in (None, "push") or parsed.splits:
            return None
        # Nothing is withdrawn yet, so a Zone that can't be resolved (its RPC is
        # down, or its chain names no Zone) leaves the challenge to Tempo.
        try:
            zone_chain_id = await self._get_zone_chain_id(zone)
            zone_id = (
                zone.zone_id if zone.zone_id is not None else _zones.id_from_chain_id(zone_chain_id)
            )
        except Exception:
            return None
        # An explicit parent chain that contradicts the Zone chain's own is a
        # misconfiguration, refused before anything is withdrawn.
        _assert_zone_parent_chain(zone.parent_chain_id, zone_chain_id)
        parent_chain_id = (
            zone.parent_chain_id
            if zone.parent_chain_id is not None
            else _zones.parent_chain_id_from_chain_id(zone_chain_id)
        )
        if chain_id is None or parent_chain_id != chain_id:
            return None
        if not _zones.is_accepted(accepted, zone_id):
            return None
        # Servers reject charge credentials for a challenge without an expiry, and a
        # withdrawal can't be undone, so refuse one before anything is withdrawn.
        if not challenge.expires:
            raise ValueError("Challenge has no expiry, so it can't be paid from a Zone.")
        # A withdrawal can't be undone, so start one only when it can settle before
        # the challenge expires; an expired challenge would invite another payment.
        if self._find_zone_withdrawal(
            challenge, zone_id, origin=origin, start_hold=start_hold
        ) is None and not _zone_settles_before_expiry(challenge.expires, zone.settlement_timeout):
            return None
        return zone_id

    async def _reconcile_zone_withdrawals(
        self,
        challenge: Challenge,
        *,
        origin: str | None,
        wanted: Callable[[], bool],
        on_submission: Callable[[str], None] | None,
    ) -> None:
        """Settle any sent Zone withdrawal that may already pay ``challenge`` before it is
        paid on Tempo.

        A retry's newly issued Challenge may change its offer so the Zone no longer pays it
        (it names no Zone, or refuses push) while still asking for the same payment. As
        mppx, which looks for an outstanding withdrawal before any payment, the lookup of
        :meth:`_find_zone_withdrawal` applies to it as to a Zone offer: one whose Challenge
        can still be redeemed fails closed, and one whose Challenge can no longer be
        redeemed is looked up first. If it bounced or moved nothing, ``challenge`` is paid
        on Tempo; if it settled, it is reported instead.

        Raises:
            ZoneSettlementPendingError: If such a withdrawal may have paid, or settled.
            PaymentOutcomeUnknownError: If its receipt can't be read.
        """
        zone = self.zone
        if zone is None or not any(state.sent for _, state in self._zone_withdrawals.values()):
            return
        # A sent withdrawal resolved the Zone's chain ID, so this reads no RPC.
        zone_chain_id = await self._get_zone_chain_id(zone)
        zone_id = (
            zone.zone_id if zone.zone_id is not None else _zones.id_from_chain_id(zone_chain_id)
        )
        resolved: set[tuple[str, int]] = set()
        while (key := self._find_zone_withdrawal(challenge, zone_id, origin=origin)) is not None:
            task, state = self._zone_withdrawals[key]
            earlier = state.challenge
            assert earlier is not None
            # One still redeemable is resumed only by a Zone payment, and one already looked
            # up for this call is still unresolved: neither may be paid again on Tempo.
            if (
                key == _zone_withdrawal_key(challenge)
                or not _zone_past_redemption(earlier.expires)
                or (key, id(task)) in resolved
            ):
                raise ZoneSettlementPendingError(
                    challenge_id=earlier.id, zone_id=zone_id, challenge=earlier
                )
            resolved.add((key, id(task)))
            trusted = origin is not None and origin == state.origin
            await self._resolve_unredeemable_zone_withdrawal(
                challenge,
                zone_id,
                key,
                task,
                state,
                trusted=trusted,
                bystander=not trusted,
                origin=origin,
                wanted=wanted,
                on_submission=on_submission,
                pay_from_zone=False,
            )

    def _find_zone_withdrawal(
        self,
        challenge: Challenge,
        zone_id: int,
        *,
        origin: str | None = None,
        other_terms: bool = True,
        any_origin: bool = False,
        start_hold: bool = True,
    ) -> str | None:
        """Return the key of the withdrawal that pays a challenge, if one was started.

        That is the withdrawal for this very Challenge, else one for a Challenge with the
        same terms (:func:`_zone_terms`) that nobody waits on now: retrying a request gets
        a newly issued Challenge, and paying that one would withdraw a second time for one
        payment intent. One that another caller still waits on belongs to that caller's
        request, so a concurrent request with the same terms pays its own (mppx). An entry
        stays until a caller takes its credential, so a late retry fails closed instead of
        paying again. Once its own Challenge can no longer be redeemed, one whose outcome
        is known (it was never sent, or it settled and returned its credential) is
        dropped (mppx). A sent one whose outcome is unknown is returned instead, so
        :meth:`_create_zone_credential` looks up whether it settled or bounced before
        anything is withdrawn again: expiry alone doesn't prove it paid nothing. One whose
        settlement a caller of another origin found is returned only to the origin that
        issued its Challenge, which learns its sender tag, and skipped for any other.
        Either is held for :data:`_zones.REDEMPTION_GRACE` after it was first found so,
        then dropped, so a withdrawal that never lands stops blocking its terms (mpp-rs).
        One a caller with other terms found settled (``settled_found``) is kept for
        that origin with no time limit.
        Failing those, and unless ``other_terms`` is false, a sent withdrawal for other
        terms to the same recipient and route holds this Challenge back
        (:meth:`_other_terms_zone_withdrawal`). With ``any_origin``, a settlement kept for its
        issuing origin is returned whatever ``origin`` is. Without ``start_hold``, as for a
        fee quote, finding one for other terms doesn't start its hold.

        Raises:
            ZoneSettlementPendingError: If a withdrawal for these terms returned its
                credential after its Challenge expired and that Challenge can still be
                redeemed: the server may have accepted or refused it, so neither sending it
                again nor withdrawing again is safe. The error names the Challenge the
                withdrawal paid, whose retry gets its credential.
        """
        key = _zone_withdrawal_key(challenge)
        if key in self._zone_withdrawals:
            return key
        terms = _zone_terms(challenge, zone_id)
        if terms is None:
            if not other_terms:
                return None
            return self._other_terms_zone_withdrawal(challenge, zone_id, terms, origin)
        same_terms = [
            (earlier_key, task, state)
            for earlier_key, (task, state) in self._zone_withdrawals.items()
            if state.terms == terms
        ]
        # A Challenge that resumed a withdrawal before retries it again: its own attempt
        # counts as a waiter, so ``wanted`` can't tell it apart, and another withdrawal
        # with these terms doesn't stand in its way.
        for earlier_key, _, state in same_terms:
            if challenge.id in state.resumed_by:
                # Known settled, it waits for its issuing origin however long it takes.
                if _zone_hold_over(state) and not state.settled_found:
                    del self._zone_withdrawals[earlier_key]
                    continue
                # Settled and kept for the issuing origin, which alone learns its sender
                # tag: any other caller is told it settled, and pays nothing again for this
                # Challenge, which it resumed.
                if (
                    (state.settled_late or state.settled_found)
                    and not any_origin
                    and (origin is None or origin != state.origin)
                ):
                    earlier = state.challenge
                    assert earlier is not None
                    raise ZoneSettlementPendingError(
                        challenge_id=earlier.id,
                        zone_id=zone_id,
                        challenge=earlier,
                        redeemed_late=True,
                        redeemable=False,
                    )
                return earlier_key
        for earlier_key, task, state in same_terms:
            # The loop above may have forgotten it already.
            if earlier_key not in self._zone_withdrawals:
                continue
            earlier = state.challenge
            assert earlier is not None
            if _zone_past_redemption(earlier.expires):
                # Held for the grace with its outcome still unresolved: forgotten, so these
                # terms pay again. One known settled waits for its issuing origin.
                if _zone_hold_over(state) and not state.settled_found:
                    del self._zone_withdrawals[earlier_key]
                    continue
                # Settled, found by a caller of another origin or with other terms: kept for
                # the issuing origin.
                if state.settled_late or state.settled_found:
                    if any_origin or (origin is not None and origin == state.origin):
                        return earlier_key
                    continue
                # Sent with its outcome unknown: it may have paid, so it is resolved
                # before anything is withdrawn again.
                if state.sent and not state.redeemed_late:
                    return earlier_key
                # Never sent (its transaction is no longer valid), or settled with its
                # credential returned: no server accepts its credential any more, so it
                # can't pay this Challenge.
                del self._zone_withdrawals[earlier_key]
                continue
            if state.redeemed_late:
                raise ZoneSettlementPendingError(
                    challenge_id=earlier.id,
                    sender_tags=_zone_sender_tags(task, state),
                    zone_id=zone_id,
                    challenge=earlier,
                    redeemed_late=True,
                )
            # ``wanted`` is true while any caller still awaits the withdrawal: it is
            # another payment in flight, not one this Challenge retries.
            if not state.wanted():
                return earlier_key
        if not other_terms:
            return None
        return self._other_terms_zone_withdrawal(
            challenge, zone_id, terms, origin, start_hold=start_hold
        )

    def _other_terms_zone_withdrawal(
        self,
        challenge: Challenge,
        zone_id: int,
        terms: str | None,
        origin: str | None,
        *,
        start_hold: bool = True,
    ) -> str | None:
        """Return the key of a sent withdrawal for other terms to the same recipient and
        route whose Challenge can no longer be redeemed and whose outcome is unknown, if
        any.

        A retry whose Challenge changed terms (amount, metadata, digest) is still the same
        payment to the same recipient, so it never withdraws while an earlier withdrawal
        to that recipient may have paid (mpp-rs). One that another caller still waits on
        is another payment in flight, and one to another recipient, for another route
        (``_mppx_scope``, such as another resource or invoice), or issued by another
        known origin, is another payment. One never sent moved nothing. One whose late
        settlement is kept for the origin that issued its Challenge is returned to a
        caller of that origin, which learns its sender tag once, and skipped for any
        other. One whose late credential was returned holds this Challenge back until its
        redemption window ends. The key returned is looked up by
        :meth:`_create_zone_credential`, which never resumes it for this Challenge: it
        reports its settlement, or pays afresh once it bounced; a caller that can't resume
        it is only told its outcome, which stays for the issuing origin. One found settled
        so (``settled_found``) is returned to a caller of that origin with no time limit,
        and skipped for any other. Once its Challenge can no
        longer be redeemed, it holds other terms back for :data:`_zones.REDEMPTION_GRACE`
        from the first time other terms find it (``other_terms_since``), its own timer:
        the withdrawal is kept, so its own terms keep failing closed until its outcome is
        known, and one whose receipt can't be read is still held only for its bounded
        hold.

        Raises:
            ZoneSettlementPendingError: If such a withdrawal's Challenge can still be
                redeemed: retrying with that Challenge gets its credential, or its late
                credential (``redeemed_late``) may still be accepted or refused.
        """
        recipient = challenge.request.get("recipient")
        if not isinstance(recipient, str):
            return None
        route = _zone_route(challenge)
        for earlier_key, (task, state) in list(self._zone_withdrawals.items()):
            earlier = state.challenge
            if earlier is None or (terms is not None and state.terms == terms):
                continue
            earlier_recipient = earlier.request.get("recipient")
            if not isinstance(earlier_recipient, str) or earlier_recipient.lower() != (
                recipient.lower()
            ):
                continue
            # Another server (realm) or route is another payment, even when the origin is
            # unknown, as for MCP tool calls.
            if earlier.realm != challenge.realm or _zone_route(earlier) != route:
                continue
            if origin is not None and state.origin is not None and origin != state.origin:
                continue
            trusted = origin is not None and origin == state.origin
            if state.settled_late:
                # Its settlement report reached no caller of the issuing origin, so it is
                # kept for one: a caller of that origin gets it once, as for its own terms.
                if trusted and not _zone_hold_over(state):
                    return earlier_key
                continue
            if state.settled_found:
                # Known to have paid, so the issuing origin is told so however long it
                # takes to return; another caller was already told and pays afresh.
                if trusted:
                    return earlier_key
                continue
            if state.redeemed_late:
                # Its credential was returned after its Challenge expired, and its server
                # may still accept or refuse it, so these terms fail closed until its
                # redemption window ends, as its own terms do (mppx).
                if _zone_past_redemption(earlier.expires):
                    continue
                raise ZoneSettlementPendingError(
                    challenge_id=earlier.id,
                    sender_tags=_zone_sender_tags(task, state) if trusted else None,
                    zone_id=zone_id,
                    challenge=earlier,
                    redeemed_late=True,
                )
            if not state.sent:
                continue
            # A caller still waiting on it, even past its redemption window, makes it
            # another payment in flight: its lookup and report are that caller's.
            if state.wanted():
                continue
            if _zone_past_redemption(earlier.expires):
                if _zone_hold_over(state):
                    continue
                # Bounded by its own timer, which its own terms never read, so they keep
                # failing closed while other terms pay again once it ends.
                now = time.time()
                if state.other_terms_since is None:
                    # A fee quote only looks: the hold starts when a payment finds it.
                    if start_hold:
                        state.other_terms_since = now
                elif now >= state.other_terms_since + _zones.REDEMPTION_GRACE:
                    continue
                return earlier_key
            raise ZoneSettlementPendingError(
                challenge_id=earlier.id,
                sender_tags=_zone_sender_tags(task, state) if trusted else None,
                zone_id=zone_id,
                challenge=earlier,
            )
        return None

    def _late_zone_withdrawal(self, credential: Credential) -> str | None:
        """Return the key of the kept withdrawal whose credential is ``credential`` and
        was returned after its Challenge expired, if any."""
        payload = credential.payload
        if not isinstance(payload, dict) or payload.get("type") != "zone":
            return None
        sender_tag = payload.get("senderTag")
        for key, (_, state) in self._zone_withdrawals.items():
            if (
                state.redeemed_late
                and state.challenge is not None
                and state.challenge.id == credential.challenge.id
                and state.sender_tag == sender_tag
            ):
                return key
        return None

    async def _create_zone_credential(
        self,
        challenge: Challenge,
        zone_id: int,
        *,
        origin: str | None = None,
        wanted: Callable[[], bool] = lambda: True,
        on_submission: Callable[[str], None] | None = None,
    ) -> Credential:
        """Pay a challenge from the Zone and return a ``zone`` credential.

        Requests a withdrawal to the recipient with the challenge-bound memo,
        then waits for the portal to settle it on Tempo. One payment intent never
        withdraws twice: concurrent and later calls for one challenge, or for a newly
        issued challenge with the same terms, resume the withdrawal already started
        and return a credential for the challenge it pays (mppx).

        A newly issued challenge resumes it only when ``origin``, the origin of the
        server that issued ``challenge``, is known and is the one that issued the
        withdrawal's challenge.

        Raises:
            ZoneSettlementPendingError: If the withdrawal did not settle in time, or a
                withdrawal already pays these terms and can't be resumed here.
            ZoneWithdrawalBouncedError: If the withdrawal settled but bounced back
                to the payer's Zone balance.
        """
        assert self.zone is not None
        key = self._find_zone_withdrawal(challenge, zone_id, origin=origin)
        if key is None:
            _assert_credential_fits(
                Credential(
                    challenge=challenge.to_echo(),
                    payload={
                        "hash": _PLACEHOLDER_HASH,
                        "senderTag": _PLACEHOLDER_HASH,
                        "type": "zone",
                        "zoneId": zone_id,
                    },
                )
            )
            key = _zone_withdrawal_key(challenge)
            state = _ZoneSend(
                wanted=wanted,
                on_submission=on_submission,
                challenge=challenge,
                origin=origin,
                terms=_zone_terms(challenge, zone_id),
            )
            # Stored before anything is sent, so concurrent calls share it.
            new_task = asyncio.ensure_future(self._request_zone_withdrawal(challenge, state))
            self._zone_withdrawals[key] = (new_task, state)
            new_key = key

            def finished(done: asyncio.Task[_ZoneWithdrawal]) -> None:
                # Only a failure before the transaction was sent is safe to retry,
                # cancellation included. After that, the withdrawal may have gone
                # through, so retries of this payment keep failing.
                if not (done.cancelled() or done.exception() is not None):
                    return
                if state.sent:
                    return
                entry = self._zone_withdrawals.get(new_key)
                if entry is not None and entry[0] is done:
                    del self._zone_withdrawals[new_key]

            new_task.add_done_callback(finished)
            task = new_task
        else:
            task, state = self._zone_withdrawals[key]
            earlier = state.challenge
            assert earlier is not None
            same = key == _zone_withdrawal_key(challenge)
            # Only the server that issued the withdrawal's challenge can redeem its
            # credential, so another (or an unknown) origin never resumes it.
            trusted = not (
                (not same and (origin is None or origin != state.origin))
                or (
                    same
                    and origin is not None
                    and state.origin is not None
                    and origin != state.origin
                )
            )
            # No server redeems its credential any more, so it can't pay this Challenge.
            # Its outcome is settled for any origin, so a withdrawal that bounced or
            # settled never blocks these terms for good.
            if _zone_past_redemption(earlier.expires):
                # A caller with other terms that can't resume it only learns its outcome:
                # whatever it finds stays for the origin that issued its Challenge.
                bystander = not trusted and (
                    state.terms is None or state.terms != _zone_terms(challenge, zone_id)
                )
                credential = await self._resolve_unredeemable_zone_withdrawal(
                    challenge,
                    zone_id,
                    key,
                    task,
                    state,
                    trusted=trusted,
                    bystander=bystander,
                    origin=origin,
                    wanted=wanted,
                    on_submission=on_submission,
                )
                assert credential is not None
                return credential
            if not trusted:
                raise ZoneSettlementPendingError(
                    challenge_id=earlier.id, zone_id=zone_id, challenge=earlier
                )
            if task.cancelled():
                # Cancelled after it was sent (it is forgotten otherwise): it may
                # have paid, so report that rather than withdraw again.
                raise PaymentOutcomeUnknownError(
                    earlier,
                    TransactionError("Zone withdrawal was cancelled after it was sent."),
                    transaction_hash=state.tx_hash,
                )
            if not same:
                state.resumed_by.add(challenge.id)
            # Pay with the earlier withdrawal: its credential carries its own Challenge.
            challenge = earlier
            previous = state.wanted
            state.wanted = lambda: previous() or wanted()
            # A retry resuming a sent withdrawal reports it, so cancelling the
            # retry's wait still names the transaction that paid.
            if state.raw_tx is not None and on_submission is not None:
                on_submission(state.raw_tx)
        return await self._settle_zone_withdrawal(challenge, zone_id, key, task, state, wanted)

    async def _resolve_unredeemable_zone_withdrawal(
        self,
        challenge: Challenge,
        zone_id: int,
        key: str,
        task: asyncio.Task[_ZoneWithdrawal],
        state: _ZoneSend,
        *,
        trusted: bool,
        bystander: bool = False,
        origin: str | None,
        wanted: Callable[[], bool],
        on_submission: Callable[[str], None] | None,
        pay_from_zone: bool = True,
    ) -> Credential | None:
        """Settle the outcome of a kept withdrawal whose Challenge can no longer be
        redeemed, before ``challenge`` pays anything.

        Expiry doesn't prove the withdrawal paid nothing, so it is looked up once. If it
        bounced, or its transaction reverted, it paid nothing and is forgotten, so
        ``challenge`` pays afresh when it still can. If it settled, it paid the merchant:
        it is reported once, to the caller whose lookup found it, so the payment can be
        reconciled instead of paid twice, and other callers pay afresh when they can.
        Found by a caller of the issuing origin, it is forgotten; found by one of another
        origin, it is kept until the issuing origin returns and learns its sender tag.
        Otherwise (its receipt is missing or can't be read, or its settlement can't be
        read) its outcome stays unknown and every retry fails closed. A missing or
        unreadable receipt holds it for :data:`_zones.REDEMPTION_GRACE` from the first
        such lookup, as a late settlement found by another origin does; after that it is
        forgotten and the terms pay again (mpp-rs).

        ``trusted`` is whether the caller's origin may resume the withdrawal (the server
        that issued its Challenge). Any other caller learns no sender tag: an outcome that
        can't be read reaches it as a bare :class:`~mpp.errors.ZoneSettlementPendingError`.
        ``bystander`` is such a caller with other terms: it is told the outcome, but
        changes nothing kept for the issuing origin, so it starts no hold and a settlement
        it finds is still reported, with its sender tag, to that origin
        (``settled_found``).

        Without ``pay_from_zone``, the Zone doesn't pay ``challenge``: where it would be paid
        afresh from the Zone, ``None`` is returned instead, so the caller pays it on Tempo.

        Raises:
            ZoneSettlementPendingError: If the withdrawal settled (``redeemed_late``), or
                its outcome can't be read.
            PaymentOutcomeUnknownError: If a trusted caller's withdrawal was sent but its
                receipt can't be read.
            ZoneWithdrawalBouncedError: If it bounced and ``challenge`` can't be paid
                afresh (it is the bounced withdrawal's own, or can't settle in time).
        """
        assert self.zone is not None
        zone = self.zone
        earlier = state.challenge
        assert earlier is not None

        def can_pay_afresh() -> bool:
            return earlier.id != challenge.id and (
                not pay_from_zone
                or _zone_settles_before_expiry(challenge.expires, zone.settlement_timeout)
            )

        async def pay_afresh() -> Credential | None:
            if not pay_from_zone:
                return None
            return await self._create_zone_credential(
                challenge, zone_id, origin=origin, wanted=wanted, on_submission=on_submission
            )

        def report(sender_tag: str | None) -> ZoneSettlementPendingError:
            return ZoneSettlementPendingError(
                challenge_id=earlier.id,
                sender_tag=sender_tag,
                zone_id=zone_id,
                challenge=earlier,
                redeemed_late=True,
                redeemable=False,
            )

        if state.settled_late or state.settled_found:
            # Found settled and reported to a caller of another origin, or one with other
            # terms. The issuing origin learns its kept sender tag once, with no new lookup;
            # any other caller pays afresh when it can.
            entry = self._zone_withdrawals.get(key)
            if trusted and entry is not None and entry[1] is state:
                # With every caller gone, it stays for the next one.
                if not wanted():
                    raise report(None)
                del self._zone_withdrawals[key]
                raise report(state.sender_tag)
            if can_pay_afresh():
                return await pay_afresh()
            raise report(None)
        try:
            task, settled = await self._look_up_unredeemable_zone_withdrawal(
                earlier, zone_id, key, task, state
            )
        except ZoneWithdrawalBouncedError:
            if not can_pay_afresh():
                if trusted:
                    raise
                raise ZoneSettlementPendingError(
                    challenge_id=earlier.id, zone_id=zone_id, challenge=earlier
                ) from None
            return await pay_afresh()
        except (ZoneSettlementPendingError, PaymentOutcomeUnknownError) as error:
            # A receipt that can't be read proves nothing either way, so the terms stay
            # blocked only for a bounded hold, not for the life of the method.
            if isinstance(error, PaymentOutcomeUnknownError) and not bystander:
                _hold_zone_withdrawal(state)
            if trusted:
                raise
            raise ZoneSettlementPendingError(
                challenge_id=earlier.id, zone_id=zone_id, challenge=earlier
            ) from None
        if settled is None:
            # Its transaction reverted, or can no longer be included: it moved nothing
            # and is forgotten.
            return await pay_afresh()
        # Concurrent callers share the lookup, so only the one whose lookup still holds the
        # entry reports the settlement, in the same step the lookup returns in with no await
        # between. A caller of the issuing origin forgets it; one of another origin keeps it,
        # untagged, for the issuing origin. Every other caller pays afresh when it can, as it
        # would after the report.
        sender_tag = settled.payload["senderTag"]
        entry = self._zone_withdrawals.get(key)
        current = entry is not None and entry[0] is task
        if current and trusted and wanted():
            del self._zone_withdrawals[key]
            raise report(sender_tag)
        # Left for the issuing origin, whose retry finds it settled, with its sender tag.
        # One issued with no known origin has no caller to learn it, so it is kept only
        # for the bounded hold below.
        if current and bystander and state.origin is not None:
            # Recorded only once a caller is told: with every caller gone, the next one
            # looks it up again.
            if wanted():
                state.settled_found = True
                state.sender_tag = sender_tag
                # Its outcome is known now, so a hold an unreadable receipt started earlier
                # no longer forgets it.
                state.held_since = None
            raise report(None)
        # Its report reaches no caller of the issuing origin now (every one was cancelled,
        # or the caller is of another origin), so it is kept, untagged, until one returns.
        if current and not state.settled_late:
            state.settled_late = True
            _hold_zone_withdrawal(state)
            state.sender_tag = sender_tag
            raise report(None)
        if can_pay_afresh():
            return await pay_afresh()
        raise report(sender_tag if trusted else None)

    async def _look_up_unredeemable_zone_withdrawal(
        self,
        challenge: Challenge,
        zone_id: int,
        key: str,
        task: asyncio.Task[_ZoneWithdrawal],
        state: _ZoneSend,
    ) -> tuple[asyncio.Task[_ZoneWithdrawal], Credential | None]:
        """Look up whether a kept withdrawal for the unredeemable ``challenge`` settled.

        A withdrawal whose send outcome was never read (its task was cancelled, or failed,
        after the transaction was sent), or is still not read after a short wait, is first
        read from its transaction's receipt on the Zone and kept as read, so its settlement
        is looked up like any other. Returns the task kept for it with the settled
        credential, or ``None`` when its transaction moved nothing, in which case it is
        forgotten.

        Raises:
            PaymentOutcomeUnknownError: If its receipt can't be read, or its send is still
                waiting and its transaction hash is unknown.
            ZoneSettlementPendingError: If its settlement can't be read.
            ZoneWithdrawalBouncedError: If it bounced.
        """
        # A send still waiting on the Zone's response holds no deadline once the Challenge
        # can no longer be redeemed, so it is waited on only briefly. Its transaction's
        # receipt is then read by hash instead, as for a send whose outcome was never read.
        if not task.done():
            await asyncio.wait({task}, timeout=_ZONE_LATE_TAG_LOOKUP)
        running = not task.done()
        if running and (state.tx_hash is None or state.sender is None):
            raise PaymentOutcomeUnknownError(
                challenge,
                TransactionError("Zone withdrawal is still being sent, so its outcome is unknown."),
                transaction_hash=state.tx_hash,
            )
        if running or task.cancelled() or task.exception() is not None:
            withdrawal = await self._look_up_zone_withdrawal(challenge, state)
            entry = self._zone_withdrawals.get(key)
            if withdrawal is None:
                if entry is not None and entry[0] is task:
                    del self._zone_withdrawals[key]
                return task, None
            found = asyncio.ensure_future(_zone_withdrawal_read(withdrawal))
            if entry is not None and entry[0] is task:
                self._zone_withdrawals[key] = (found, state)
            task = found
        settled = await self._settle_zone_withdrawal(
            challenge, zone_id, key, task, state, lambda: False
        )
        return task, settled

    async def _look_up_zone_withdrawal(
        self, challenge: Challenge, state: _ZoneSend
    ) -> _ZoneWithdrawal | None:
        """Read a sent withdrawal from its transaction's receipt on the Zone, or return
        ``None`` when the transaction reverted, and so moved nothing.

        A missing receipt never proves the transaction moved nothing: the node answering
        may not have seen the block that included it yet.

        Raises:
            PaymentOutcomeUnknownError: If the receipt can't be read or is missing, or names
                neither the outbox's event nor a block to derive the sender tag from.
        """
        assert self.zone is not None
        zone = self.zone
        tx_hash = state.tx_hash
        sender = state.sender
        rpc: dict[str, Any] = {} if zone.http_client is None else {"client": zone.http_client}
        receipt: object = None
        cause: Exception | None = None
        if tx_hash is not None and sender is not None:
            try:
                receipt = await asyncio.wait_for(
                    _rpc_call(zone.rpc_url, "eth_getTransactionReceipt", [tx_hash], **rpc),
                    _ZONE_LATE_TAG_LOOKUP,
                )
            except Exception as error:
                cause = error
        if sender is None or not is_dict(receipt):
            raise PaymentOutcomeUnknownError(
                challenge,
                TransactionError(
                    f"Zone withdrawal transaction {tx_hash} was sent, but its receipt "
                    "could not be read from the Zone."
                ),
                transaction_hash=tx_hash,
            ) from cause
        receipt_hash = receipt.get("transactionHash")
        receipt_hash = receipt_hash if isinstance(receipt_hash, str) else tx_hash
        assert receipt_hash is not None
        if receipt.get("status") == "0x0":
            return None
        withdrawal = _zone_withdrawal_from_receipt(receipt, sender, receipt_hash)
        if withdrawal is None:
            raise PaymentOutcomeUnknownError(
                challenge,
                TransactionError(
                    "Zone withdrawal request did not emit WithdrawalRequested, and its receipt "
                    "names no block to derive its sender tag from."
                ),
                transaction_hash=receipt_hash,
            )
        return withdrawal

    async def _pin_zone_search_start(
        self, request: dict[str, Any], state: _ZoneSend, time_left: float | None
    ) -> None:
        """Record the first Tempo block a kept withdrawal's settlement search covers,
        when none is recorded yet: the lookback window before Tempo's latest block.

        The withdrawal was sent before now, so its settlement can't precede that
        window. A failed read leaves it unrecorded; the read stops at the Challenge's
        expiry, or after a short bound once it expired.
        """
        if state.search_from is not None:
            return
        timeout = min(time_left, _ZONE_LATE_TAG_LOOKUP) if time_left else _ZONE_LATE_TAG_LOOKUP
        try:
            latest = await asyncio.wait_for(
                _rpc_call(self._rpc_url_for(request), "eth_blockNumber", [], **self._rpc),
                timeout=timeout,
            )
            block = int(latest, 16)
        except Exception:
            return
        if state.search_from is None:
            state.search_from = max(block - _zones.LOOKBACK_BLOCKS, 0)

    async def _derive_zone_sender_tags(
        self, withdrawal: _ZoneWithdrawal, state: _ZoneSend, deadline: float
    ) -> tuple[str, ...]:
        """The sender tags a withdrawal whose receipt had no event may carry, derived
        from the state of the Zone block that includes it (mpp-rs ``derived_sender_tags``).

        A retry looks the transaction's receipt up again first: if the Zone moved it to another
        block, as after a reorg, the tags come from that block, and replace the tags derived
        from the earlier one once they are derived. A lookup that proves nothing retries the
        newest block a receipt named if its tags weren't derived, falling back to the last
        derived ones, and otherwise keeps those. The lookup stops well before the derivation's
        ``deadline``, so a stalled one never keeps a retry from the tags already derived for
        that block. The outbox reads are pinned to that block's hash and its parent's.

        Each derivation that learns its block from a receipt takes the next observation
        number. Its tags are kept only if no derivation that observed a block later kept
        others, so an older block derived last never replaces a newer one, and a newer
        block derived last still replaces an older one.

        Raises:
            SenderTagUnderivableError: If no receipt named a block, or the block's
                outbox state names no withdrawal for the transaction.
        """
        assert self.zone is not None
        zone = self.zone
        rpc: dict[str, Any] = {} if zone.http_client is None else {"client": zone.http_client}
        # 0 for a block no receipt proved (a lookup that proved nothing): kept only when
        # no tags were derived yet.
        observation = 0
        # Tags to fall back to when retrying an observed block whose outbox read failed.
        fallback: tuple[str, tuple[str, ...]] | None = None
        started = asyncio.get_running_loop().time()
        if not state.derivation_started:
            # The first derivation uses the receipt the send returned.
            state.derivation_started = True
            block_hash = withdrawal.block_hash
            if block_hash is not None:
                state.observations += 1
                observation = state.observations
                state.observed_block = (block_hash, observation)
        else:
            try:
                receipt = await asyncio.wait_for(
                    _rpc_call(
                        zone.rpc_url,
                        "eth_getTransactionReceipt",
                        [withdrawal.transaction_hash],
                        **rpc,
                    ),
                    timeout=min(_ZONE_RECEIPT_REFRESH_TIMEOUT, deadline / 2),
                )
            except Exception:
                receipt = None
            included = _zone_included_block(receipt, withdrawal.transaction_hash)
            if included is not None:
                state.observations += 1
                observation = state.observations
                block_hash = included
                state.observed_block = (block_hash, observation)
            else:
                # Read after the lookup, so a block a concurrent retry derived meanwhile
                # wins.
                derived = state.derived_sender_tags
                observed = state.observed_block
                if observed is not None and observed[1] > state.derived_observation:
                    # A receipt named a newer block whose outbox read failed: retry it,
                    # keeping the last derived tags if this read fails too.
                    block_hash, observation = observed
                    fallback = derived
                else:
                    block_hash = derived[0] if derived is not None else withdrawal.block_hash
        if block_hash is None:
            raise _zones.SenderTagUnderivableError(
                f"Zone withdrawal transaction {withdrawal.transaction_hash} has no block."
            )
        derived = state.derived_sender_tags
        if derived is not None and derived[0] == block_hash:
            # A newer observation of the kept block: an older derivation of another block
            # still reading must not replace it.
            state.derived_observation = max(state.derived_observation, observation)
            return derived[1]
        read = _zones.sender_tag_candidates(
            zone.rpc_url,
            block_hash=block_hash,
            sender=withdrawal.sender,
            transaction_hash=withdrawal.transaction_hash,
            client=zone.http_client,
        )
        if fallback is None:
            tags = await read
        else:
            # Bounded so a stalled read still leaves time to use the fallback tags.
            elapsed = asyncio.get_running_loop().time() - started
            try:
                tags = await asyncio.wait_for(read, timeout=max((deadline - elapsed) / 2, 0))
            except Exception:
                return fallback[1]
        # Kept only if no derivation that observed its block later kept others.
        if state.derived_sender_tags is None or observation > state.derived_observation:
            state.derived_sender_tags = (block_hash, tags)
            state.derived_observation = observation
        return tags

    async def _settle_zone_withdrawal(
        self,
        challenge: Challenge,
        zone_id: int,
        key: str,
        task: asyncio.Task[_ZoneWithdrawal],
        state: _ZoneSend,
        wanted: Callable[[], bool],
    ) -> Credential:
        """Wait for a sent Zone withdrawal to settle and return its credential."""
        assert self.zone is not None
        zone = self.zone
        request = challenge.request
        withdrawal = await asyncio.shield(task)
        # The tag a late credential carried, else the tag the receipt carried.
        sender_tags = (state.sender_tag,) if state.sender_tag else withdrawal.sender_tags
        if not sender_tags:
            # Derived until a read succeeds, then kept while the transaction stays in the
            # same block. A failed or slow read on the Zone is resumable: the withdrawal
            # stays kept for this Challenge, so a retry reads again without withdrawing
            # again. The read stops at the Challenge's expiry, or after a short bound once
            # it expired, since a settlement from before the expiry can still be redeemed
            # within the server's grace.
            #
            # Where the settlement search starts is pinned first, while Tempo's tip is
            # still close to when the withdrawal was sent: a derivation that takes long
            # would otherwise move the search's lookback window past a settlement made
            # in the meantime. Retries keep the first pinned start.
            await self._pin_zone_search_start(request, state, _zone_time_left(challenge.expires))
            time_left = _zone_time_left(challenge.expires)
            deadline = time_left if time_left else _ZONE_LATE_TAG_LOOKUP
            try:
                sender_tags = await asyncio.wait_for(
                    self._derive_zone_sender_tags(withdrawal, state, deadline),
                    timeout=deadline,
                )
            except _zones.SenderTagUnderivableError as refusal:
                # The Zone's outbox state is fixed, so every retry would be refused the
                # same way: report the sent withdrawal by its hash to reconcile instead.
                # The refusal says why (no block, no withdrawal, or too many candidates).
                refused = TransactionError(
                    f"Zone withdrawal transaction {withdrawal.transaction_hash} was sent, but "
                    f"its sender tag can't be derived: {refusal}"
                )
                refused.__cause__ = refusal
                raise PaymentOutcomeUnknownError(
                    challenge, refused, transaction_hash=withdrawal.transaction_hash
                ) from refusal
            except Exception as cause:
                # A transient read failure. Pin where the settlement search starts now if
                # the read before the derivation failed, so a retry that reads the tags
                # much later still covers a settlement that happened in between.
                await self._pin_zone_search_start(request, state, time_left)
                failure = TransactionError(
                    f"Zone withdrawal transaction {withdrawal.transaction_hash} was sent, but "
                    "its sender tag could not be read from the Zone."
                )
                failure.__cause__ = cause
                raise ZoneSettlementPendingError(
                    challenge_id=challenge.id, zone_id=zone_id, challenge=challenge
                ) from failure

        def searched_from(block: int) -> None:
            if state.search_from is None:
                state.search_from = block

        # Wait until the Challenge expires at most. After that, look once: only a
        # settlement from before the expiry can still be redeemed.
        expired = _zone_challenge_expired(challenge.expires)
        try:
            settlement, sender_tag = await _zones.wait_for_settled_withdrawal(
                self._rpc_url_for(request),
                portal=_zones.portal_address(zone_id),
                sender_tags=sender_tags,
                to=request["recipient"],
                timeout=0.0
                if expired
                else _zone_settlement_timeout(challenge.expires, zone.settlement_timeout),
                first_scan_limit=None if expired else _zone_time_left(challenge.expires),
                from_block=state.search_from,
                on_search_start=searched_from,
                **self._rpc,
            )
        except Exception as cause:
            raise ZoneSettlementPendingError(
                challenge_id=challenge.id,
                sender_tags=sender_tags,
                zone_id=zone_id,
                challenge=challenge,
            ) from cause
        entry = self._zone_withdrawals.get(key)
        if not settlement.callback_success:
            # The withdrawal bounced back to the payer's Zone balance and paid
            # nothing, so forget it: paying again withdraws again (mpp-rs
            # ``ZoneWithdrawalBounced``). The server would reject its credential.
            if entry is not None and entry[0] is task:
                del self._zone_withdrawals[key]
            raise ZoneWithdrawalBouncedError(
                challenge_id=challenge.id,
                sender_tag=sender_tag,
                zone_id=zone_id,
                challenge=challenge,
            )
        # Forget the withdrawal once a caller takes its credential: it pays once, so a
        # later Challenge with the same terms is a new payment. One taken after its
        # Challenge expired is accepted only by a server that grants a grace, so it stays
        # for a retry of its own Challenge, which would otherwise pay again on Tempo, and
        # blocks other Challenges with its terms until a server accepts it or its
        # redemption window ends.
        # With every caller gone, it stays too, so a retry finds it settled instead of
        # withdrawing again.
        if entry is not None and entry[0] is task and wanted():
            if _zone_challenge_expired(challenge.expires):
                state.redeemed_late = True
                state.sender_tag = sender_tag
            else:
                del self._zone_withdrawals[key]
        return Credential(
            challenge=challenge.to_echo(),
            payload={
                "hash": settlement.transaction_hash,
                "senderTag": sender_tag,
                "type": "zone",
                "zoneId": zone_id,
            },
        )

    async def _request_zone_withdrawal(
        self, challenge: Challenge, state: _ZoneSend
    ) -> _ZoneWithdrawal:
        """Withdraw the challenge amount from the Zone to its recipient and return it sent.

        The withdrawal carries the challenge-bound memo. Its bounce refunds the
        payer, not the payee's Zone address. It has its sender tag when the receipt
        carries the outbox's ``WithdrawalRequested`` event, and leaves it to be derived
        when the Zone RPC redacts that event.
        """
        # pytempo ships no type information.
        from eth_abi.abi import encode
        from eth_hash.auto import keccak
        from pytempo import Call, TempoTransaction  # pyright: ignore[reportMissingTypeStubs]

        from mpp.methods.tempo.intents import APPROVE_SELECTOR

        assert self.zone is not None
        zone = self.zone
        account = zone.account or self.account
        if account is None:
            raise ValueError("Zone payments require an account.")
        root_account = self.root_account if zone.account is None else None
        sender = root_account or account.address
        request = challenge.request
        amount = int(request["amount"])
        currency = request["currency"]
        recipient = request["recipient"]
        memo = encode_attribution(
            challenge_id=challenge.id, server_id=challenge.realm, client_id=self.client_id
        )
        rpc_url = zone.rpc_url
        rpc: dict[str, Any] = {} if zone.http_client is None else {"client": zone.http_client}
        # Where its settlement search starts is pinned before it is sent, so a lookup long
        # after (once its callers were cancelled, or its send's outcome was lost) still
        # covers a settlement right after the send. Read beside the preparation; a failed
        # read sends nothing, since a later search would have no start from before then.
        pin = asyncio.ensure_future(
            self._pin_zone_search_start(request, state, _zone_time_left(challenge.expires))
        )
        _ZONE_BACKGROUND_READS.add(pin)
        pin.add_done_callback(_ZONE_BACKGROUND_READS.discard)
        chain_id = await self._get_zone_chain_id(zone)

        # The outbox pulls the amount plus its withdrawal fee.
        fee = await self._zone_withdrawal_fee()
        # The fee is spent in the charge currency too, so the client's amount caps
        # bound the whole withdrawal, not just the amount the challenge names.
        max_atomic, max_token = self._amount_caps()
        if max_atomic is not None and amount + fee > max_atomic:
            raise ValueError(
                "Tempo charge amount plus Zone withdrawal fee exceeds max_atomic_amount."
            )
        if max_token is not None and amount + fee > max_token:
            raise ValueError("Tempo charge amount plus Zone withdrawal fee exceeds max_amount.")
        # The client's spending options counted the fee quoted before signing (none when
        # this replaces a withdrawal found already sent): a larger one is checked again
        # with them, nothing sent yet, and refused if they don't allow it.
        limit = fee_limit(challenge)
        if limit is not None and fee > limit.fee:
            await limit.check(fee)
        approve = "0x" + APPROVE_SELECTOR + _abi_words(_zones.ZONE_OUTBOX, amount + fee)
        withdrawal = (
            "0x"
            + _zones.REQUEST_WITHDRAWAL_SELECTOR
            + encode(
                ["address", "address", "uint128", "bytes32", "uint64", "address", "bytes", "bytes"],
                [currency, recipient, amount, bytes.fromhex(memo[2:]), 0, sender, b"", b""],
            ).hex()
        )
        calls = ((currency, approve), (_zones.ZONE_OUTBOX, withdrawal))
        gas_limit = (
            int(
                await _rpc_call(
                    rpc_url,
                    "eth_estimateGas",
                    [
                        {
                            "from": sender,
                            "calls": [
                                {"to": to, "value": "0x0", "data": data} for to, data in calls
                            ],
                        },
                        "latest",
                    ],
                    **rpc,
                ),
                16,
            )
            + _ZONE_GAS_MARGIN
        )
        gas_price = int(await _rpc_call(rpc_url, "eth_gasPrice", [], **rpc), 16)
        policy = _get_payer_policy(chain_id, self.payer_fee_policy)
        if gas_price < 0 or gas_price > policy.max_fee_per_gas:
            raise TransactionError("RPC gas-price quote exceeds payer fee policy")
        if gas_limit * gas_price > policy.max_total_fee:
            raise TransactionError("Transaction exceeds payer total-fee budget")
        valid_before = _zone_valid_before(challenge.expires, zone.settlement_timeout)
        if valid_before <= time.time():
            raise TransactionError(
                "Challenge expires too soon for a Zone withdrawal to settle; "
                "request a new challenge"
            )
        tx = TempoTransaction.create(
            chain_id=chain_id,
            gas_limit=gas_limit,
            max_fee_per_gas=gas_price,
            max_priority_fee_per_gas=min(gas_price, policy.max_priority_fee_per_gas),
            nonce=0,
            nonce_key=EXPIRING_NONCE_KEY,
            valid_before=valid_before,
            calls=tuple(Call.create(to=to, value=0, data=data) for to, data in calls),
        )
        # Sign first: a failure until here sent nothing, so the challenge may be retried.
        if root_account:
            from pytempo import sign_tx_access_key  # pyright: ignore[reportMissingTypeStubs]

            signed_tx = sign_tx_access_key(tx, account.private_key, root_account)
        else:
            signed_tx = tx.sign(account.private_key)
        raw_tx = "0x" + signed_tx.encode().hex()
        # The signed transaction fixes its hash, so a lost send response can still be
        # recovered from the Zone.
        tx_hash = "0x" + keccak(bytes.fromhex(raw_tx[2:])).hex()
        await pin
        if state.search_from is None:
            raise TransactionError(
                "Tempo's latest block could not be read, so the Zone withdrawal was not sent."
            )
        # Every caller was cancelled while the withdrawal was prepared: sending
        # it now would pay with no one left to receive the credential.
        if not state.wanted():
            raise asyncio.CancelledError("Zone withdrawal cancelled before submission")
        state.sent = True
        state.raw_tx = raw_tx
        state.tx_hash = tx_hash
        state.sender = sender
        if state.on_submission is not None:
            state.on_submission(raw_tx)
        try:
            receipt = await _rpc_call(rpc_url, "eth_sendRawTransactionSync", [raw_tx], **rpc)
        except Exception as cause:
            # A failure that cannot have reached the Zone moved nothing, so the
            # challenge may be retried.
            if _zone_submission_failed(cause):
                state.sent = False
                state.raw_tx = None
                raise TransactionError(f"Zone withdrawal submission failed: {cause}") from cause
            receipt = await _recover_zone_receipt(
                rpc_url, tx_hash, rpc, time_left=_zone_time_left(challenge.expires)
            )
            if receipt is None:
                raise PaymentOutcomeUnknownError(
                    challenge,
                    TransactionError(
                        f"Zone withdrawal outcome is unknown: transaction {tx_hash} may have "
                        "been sent. Retrying this challenge does not withdraw again."
                    ),
                    transaction_hash=tx_hash,
                ) from cause
        if not is_dict(receipt):
            raise PaymentOutcomeUnknownError(
                challenge,
                TransactionError(f"Zone withdrawal transaction {tx_hash} returned no receipt."),
                transaction_hash=tx_hash,
            )
        receipt_hash = receipt.get("transactionHash")
        receipt_hash = receipt_hash if isinstance(receipt_hash, str) else tx_hash
        # A reverted withdrawal moved nothing, so the challenge may be retried.
        if receipt.get("status") == "0x0":
            state.sent = False
            raise TransactionError(f"Zone withdrawal transaction {receipt_hash} reverted.")
        withdrawal = _zone_withdrawal_from_receipt(receipt, sender, receipt_hash)
        if withdrawal is not None:
            return withdrawal
        # It went through but its sender tag can't be read, so it may still pay.
        raise PaymentOutcomeUnknownError(
            challenge,
            TransactionError(
                "Zone withdrawal request did not emit WithdrawalRequested, and its receipt "
                "names no block to derive its sender tag from."
            ),
            transaction_hash=receipt_hash,
        )

    def _encode_transfer(self, to: str, amount: int) -> str:
        """Encode a TIP-20 transfer call.

        Selector: 0xa9059cbb = keccak256("transfer(address,uint256)")[:4]
        """
        selector = "a9059cbb"
        return f"0x{selector}{_abi_address(to)}{_abi_uint256(amount)}"

    def _encode_transfer_with_memo(self, to: str, amount: int, memo: str) -> str:
        """Encode a TIP-20 transferWithMemo call.

        Selector: 0x95777d59 = keccak256(
            "transferWithMemo(address,uint256,bytes32)"
        )[:4]
        """
        selector = "95777d59"
        to_padded = _abi_address(to)
        amount_padded = _abi_uint256(amount)
        memo_clean = memo[2:] if memo.startswith("0x") else memo
        if len(memo_clean) != 64:
            raise ValueError(f"memo must be exactly 32 bytes (64 hex chars), got {len(memo_clean)}")
        if not all(c in "0123456789abcdefABCDEF" for c in memo_clean):
            raise ValueError("memo must be hex-encoded")
        return f"0x{selector}{to_padded}{amount_padded}{memo_clean.lower()}"


def _zone_withdrawal_from_receipt(
    receipt: dict[str, Any], sender: str, receipt_hash: str
) -> _ZoneWithdrawal | None:
    """Read a withdrawal from its transaction's successful receipt, or return ``None``
    when the receipt names neither the outbox's event nor a block."""
    from eth_abi.abi import decode

    block_hash = _zone_block_hash(receipt.get("blockHash"))
    logs = receipt.get("logs")
    for log in logs if is_list(logs) else []:
        topics = log.get("topics") if is_dict(log) else None
        data = log.get("data") if is_dict(log) else None
        if (
            not is_list(topics)
            or len(topics) != 3
            or not isinstance(topics[0], str)
            or topics[0].lower() != _zones.WITHDRAWAL_REQUESTED_TOPIC
            or not isinstance(topics[2], str)
            or not isinstance(data, str)
            or str(log.get("address", "")).lower() != _zones.ZONE_OUTBOX
        ):
            continue
        try:
            fields = decode(list(_zones.REQUESTED_DATA_TYPES), bytes.fromhex(data[2:]))
        except Exception:
            continue
        return _ZoneWithdrawal(
            block_hash=block_hash,
            sender=sender,
            transaction_hash=receipt_hash,
            sender_tags=(
                _zones.sender_tag(
                    sender="0x" + topics[2][-40:],
                    transaction_hash=receipt_hash,
                    fallback_nonce=int(fields[6]),
                ),
            ),
        )
    # A Zone RPC that redacts logs leaves the outbox's event out of the payer's
    # receipt: its sender tag is derived from the outbox's ``lastFallbackNonce``.
    if block_hash is not None:
        return _ZoneWithdrawal(
            block_hash=block_hash,
            sender=sender,
            transaction_hash=receipt_hash,
            sender_tags=None,
        )
    return None


async def _zone_withdrawal_read(withdrawal: _ZoneWithdrawal) -> _ZoneWithdrawal:
    """Return a withdrawal read after its send, so it is kept like one just sent."""
    return withdrawal


# A 32-byte value standing in for a transaction hash or sender tag not known yet.
_PLACEHOLDER_HASH = "0x" + "00" * 32


def _assert_credential_fits(credential: Credential) -> None:
    """Refuse a payment the client sends itself when the credential naming it would be too
    large for a server to read (mppx tempo/client/Charge.ts).

    Its server could not redeem it, and a 402 for it could not be told apart from one for an
    unpaid request, so paying would only move funds no server accepts.
    """
    if len(credential.to_authorization()) > MAX_AUTHORIZATION_SIZE:
        raise ValueError(
            f"Credential for challenge {credential.challenge.id} would be too large to send, "
            "so it was not paid."
        )


def _zone_withdrawal_key(challenge: Challenge) -> str:
    """Key a Zone withdrawal by its whole Challenge, so another realm's or request's
    challenge with the same ID never matches.

    The unbound description is left out: a header-parsed Challenge reads characters
    above U+00FF in it as ``uXXXX`` text, so its structured form must match the same key.
    """
    return json.dumps(
        [
            challenge.id,
            challenge.realm,
            challenge.method,
            challenge.intent,
            challenge.request,
            challenge.expires,
            challenge.digest,
            challenge.opaque,
        ],
        sort_keys=True,
        default=str,
    )


def _zone_terms(challenge: Challenge, zone_id: int) -> str | None:
    """Key what a Challenge asks to be paid from a Zone (mppx), or ``None`` when it
    can't be read.

    The JCS of the Zone ID, realm, method, intent, request, digest and route
    metadata: the opaque metadata without the issuance nonces (``_mppx_nonce``,
    ``_mpp_nonce``) and the expiry grace marker (``_mppx_expiry_grace``), keeping
    ``_mppx_scope``, so another route never matches. The ID
    and expiry each issuance changes are left out, so a retry's newly issued
    Challenge for the same payment matches.
    """
    opaque = challenge.opaque
    if opaque is not None and not is_dict(opaque):
        return None
    meta = {
        key: value
        for key, value in (opaque or {}).items()
        if key not in ("_mppx_nonce", "_mpp_nonce", "_mppx_expiry_grace")
    }
    terms: dict[str, Any] = {
        "zoneId": zone_id,
        "realm": challenge.realm,
        "method": challenge.method,
        "intent": challenge.intent,
        "request": challenge.request,
    }
    if challenge.digest is not None:
        # One body's digest may arrive colonless or in the byte-sequence form (servers
        # changed form across releases): key both the same so a retry resumes.
        terms["digest"] = _body_digest.canonical(challenge.digest)
    if meta:
        terms["meta"] = meta
    try:
        return rfc8785.dumps(terms).decode()
    except Exception:
        return None


def _zone_route(challenge: Challenge) -> tuple[Any, Any]:
    """The route a Challenge was issued for: the ``_mppx_scope`` its request and opaque
    metadata bind (such as a resource or an invoice), each ``None`` when absent."""
    opaque = challenge.opaque
    return (
        challenge.request.get("_mppx_scope"),
        opaque.get("_mppx_scope") if is_dict(opaque) else None,
    )


def _hold_zone_withdrawal(state: _ZoneSend) -> None:
    """Start a withdrawal's hold past its redemption window, if it hasn't started."""
    if state.held_since is None:
        state.held_since = time.time()


def _zone_hold_over(state: _ZoneSend) -> bool:
    """Whether a withdrawal's hold past its redemption window has ended, so it no longer
    blocks its terms."""
    held_since = state.held_since
    return held_since is not None and time.time() >= held_since + _zones.REDEMPTION_GRACE


def _zone_past_redemption(expires: str | None) -> bool:
    """Whether a Challenge expired longer ago than any server accepts its credential."""
    if not expires:
        return False
    try:
        deadline = _parse_expires(expires) + timedelta(seconds=_zones.REDEMPTION_GRACE)
    except OverflowError:
        # An expiry within the grace of datetime.max is never past redemption.
        return False
    return datetime.now(UTC) >= deadline


def _zone_sender_tags(
    task: asyncio.Task[_ZoneWithdrawal], state: _ZoneSend
) -> tuple[str, ...] | None:
    """The sender tags known for a kept withdrawal, or ``None`` when none were read yet.

    The tag its late credential carried comes first, then the tag its receipt carried,
    then the candidates last derived from the Zone's outbox.
    """
    if state.sender_tag:
        return (state.sender_tag,)
    if task.done() and not task.cancelled() and task.exception() is None:
        tags = task.result().sender_tags
        if tags is not None:
            return tags
    derived = state.derived_sender_tags
    return derived[1] if derived is not None else None


def _zone_block_hash(value: object) -> str | None:
    """A Zone receipt's block hash, lowercase, or ``None`` when it names none."""
    if not isinstance(value, str) or _BLOCK_HASH_RE.fullmatch(value) is None:
        return None
    return value.lower()


def _zone_included_block(receipt: object, transaction_hash: str) -> str | None:
    """The hash of the block that includes ``transaction_hash`` by its successful
    receipt, or ``None`` when the receipt is for another transaction or shows no
    success, so it proves nothing about where the withdrawal is."""
    if not is_dict(receipt):
        return None
    hash_ = receipt.get("transactionHash")
    if (
        not isinstance(hash_, str)
        or hash_.lower() != transaction_hash.lower()
        or receipt.get("status") != "0x1"
    ):
        return None
    return _zone_block_hash(receipt.get("blockHash"))


def _zone_challenge_expired(expires: str | None) -> bool:
    """Whether a Challenge with an expiry has reached it."""
    return _zone_time_left(expires) == 0


def _zone_settles_before_expiry(expires: str | None, settlement_timeout: float | None) -> bool:
    """Whether a Zone withdrawal can be sent and waited on before ``expires``.

    A challenge without an expiry never qualifies: servers reject its credentials.
    """
    if not expires:
        return False
    timeout = (
        _zones.DEFAULT_SETTLEMENT_TIMEOUT if settlement_timeout is None else settlement_timeout
    )
    remaining = (_parse_expires(expires) - datetime.now(UTC)).total_seconds()
    return remaining > timeout + _ZONE_SUBMISSION_MARGIN


def _zone_settlement_timeout(expires: str | None, settlement_timeout: float | None) -> float:
    """Seconds to wait for settlement: ``settlement_timeout``, cut short at ``expires``."""
    timeout = (
        _zones.DEFAULT_SETTLEMENT_TIMEOUT if settlement_timeout is None else settlement_timeout
    )
    if not expires:
        return timeout
    remaining = (_parse_expires(expires) - datetime.now(UTC)).total_seconds()
    return max(0.0, min(timeout, remaining))


def _zone_time_left(expires: str | None) -> float | None:
    """Seconds left before ``expires`` (0 once it passed), or ``None`` without one."""
    if not expires:
        return None
    return max(0.0, (_parse_expires(expires) - datetime.now(UTC)).total_seconds())


def _zone_valid_before(expires: str | None, settlement_timeout: float | None) -> int:
    """Return a Zone withdrawal's ``valid_before``: late enough to settle and pay.

    A withdrawal included after ``expires`` minus the settlement timeout and
    submission margin could settle too late for its credential, so the
    transaction stops being valid then.
    """
    if not expires:
        return _expiring_valid_before(None)
    timeout = (
        _zones.DEFAULT_SETTLEMENT_TIMEOUT if settlement_timeout is None else settlement_timeout
    )
    cutoff = _parse_expires(expires) - timedelta(seconds=timeout + _ZONE_SUBMISSION_MARGIN)
    # _expiring_valid_before adds one second to the supplied expiry.
    return _expiring_valid_before((cutoff - timedelta(seconds=1)).isoformat())


def _parse_expires(expires: str) -> datetime:
    parsed = datetime.fromisoformat(expires.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=UTC)


def _zone_submission_failed(error: Exception) -> bool:
    """Whether a Zone withdrawal's send failed definitively, before it could pay.

    Classified as the push broadcast does: a definitive JSON-RPC error, or a
    transport failure before the request was sent (connect, pool). Anything
    else may have reached the Zone.
    """
    import httpx

    from mpp.methods.tempo._rpc import RpcError
    from mpp.methods.tempo.intents import _is_ambiguous_broadcast_error

    if isinstance(error, RpcError):
        return not _is_ambiguous_broadcast_error(error.response, resubmitted=True)
    if isinstance(error, httpx.HTTPError):
        return not _is_ambiguous_broadcast_error(error)
    return False


async def _recover_zone_receipt(
    rpc_url: str, tx_hash: str, rpc: dict[str, Any], *, time_left: float | None = None
) -> dict[str, Any] | None:
    """Look for a Zone withdrawal's receipt after its send response failed.

    Every request is bounded by what is left of the recovery window, cut short at
    ``time_left`` (the Challenge's remaining lifetime), so a slow Zone RPC can't
    stretch recovery past either.
    """
    budget = _ZONE_RECEIPT_RECOVERY_TIMEOUT
    if time_left is not None:
        budget = min(budget, time_left)
    deadline = time.monotonic() + budget
    first = True
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0 and not first:
            return None
        # The first lookup always runs, briefly bounded even with no time left.
        timeout = max(remaining, _ZONE_RECEIPT_FIRST_LOOKUP) if first else remaining
        first = False
        try:
            receipt = await asyncio.wait_for(
                _rpc_call(rpc_url, "eth_getTransactionReceipt", [tx_hash], **rpc), timeout
            )
        except Exception:
            receipt = None
        if is_dict(receipt):
            return receipt
        if time.monotonic() + _zones.POLLING_INTERVAL > deadline:
            return None
        await asyncio.sleep(_zones.POLLING_INTERVAL)


def _check_recipient_addresses(request: dict[str, Any]) -> None:
    """Reject a primary or split recipient that is not a 20-byte hex address.

    The transfer calldata embeds each recipient as one ABI word, so a longer
    value would spill into the amount word and sign a transfer the amount caps
    never saw.
    """
    recipient = request.get("recipient")
    if not isinstance(recipient, str) or _ADDRESS_RE.fullmatch(recipient) is None:
        raise ValueError(f"Challenge recipient is not a valid address: {recipient!r}")
    method_details = request.get("methodDetails")
    splits = method_details.get("splits") if is_dict(method_details) else None
    if splits is not None and not is_list(splits):
        raise ValueError("Challenge splits must be a list")
    # As mppx's charge request schema: one to ten splits. A verifier refuses an empty list,
    # so paying it as a plain push would spend funds for a credential it rejects.
    from mpp.methods.tempo.schemas import MAX_SPLITS

    if splits is not None and not 1 <= len(splits) <= MAX_SPLITS:
        raise ValueError(f"Challenge splits must name 1 to {MAX_SPLITS} recipients")
    for split in splits or ():
        split_recipient = split.get("recipient") if is_dict(split) else None
        if not isinstance(split_recipient, str) or _ADDRESS_RE.fullmatch(split_recipient) is None:
            raise ValueError(
                f"Challenge split recipient is not a valid address: {split_recipient!r}"
            )


async def _send_raw_transaction_sync(
    rpc_url: str,
    raw_tx: str,
    challenge: Challenge | None = None,
    *,
    client: Any | None = None,
) -> str:
    """Broadcast a signed transaction, wait for its receipt and return its hash.

    A node that answers with a definitive JSON-RPC error refused the
    transaction. Any other failure (a timeout, a lost response, EIP-7966's
    code 4 for a pooled but unconfirmed transaction, or "already known") may
    come after the node accepted it, so it raises ``PaymentOutcomeUnknownError``
    with the transaction's hash rather than an error the caller could take as
    "nothing was paid". This classifies errors as the server's broadcast does.
    """
    import httpx
    from eth_hash.auto import keccak

    from mpp.methods.tempo._rpc import RpcError
    from mpp.methods.tempo.intents import _is_ambiguous_broadcast_error

    def unknown(error: BaseException) -> PaymentOutcomeUnknownError:
        tx_hash = "0x" + keccak(bytes.fromhex(raw_tx.removeprefix("0x"))).hex()
        return PaymentOutcomeUnknownError(challenge, error, transaction_hash=tx_hash)

    if challenge is not None:
        _push_transaction_expiry(challenge.expires)
    try:
        receipt = await _rpc_call(rpc_url, "eth_sendRawTransactionSync", [raw_tx], client=client)
    except RpcError as error:
        # A replay of the payer's own transaction means it may already be
        # paid, never that nothing was, so it is an unknown outcome here.
        if _is_ambiguous_broadcast_error(error.response, resubmitted=True):
            raise unknown(error) from error
        raise TransactionError(f"Transaction submission failed: {error}") from error
    except RuntimeError as error:
        raise TransactionError(f"Transaction submission failed: {error}") from error
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as error:
        raise unknown(error) from error
    tx_hash = receipt.get("transactionHash") if is_dict(receipt) else None
    if (
        not isinstance(tx_hash, str)
        or re.fullmatch(r"0x[0-9a-fA-F]{64}", tx_hash) is None
        or receipt.get("status") not in ("0x0", "0x1")
    ):
        raise unknown(TransactionError("Incomplete transaction receipt returned"))
    if receipt.get("status") == "0x0":
        raise TransactionError(f"Transaction {tx_hash} reverted")
    return tx_hash


def _abi_address(address: str) -> str:
    """ABI-encode a 20-byte hex address as one 32-byte word (64 hex chars)."""
    if not isinstance(address, str) or _ADDRESS_RE.fullmatch(address) is None:
        raise ValueError(f"Invalid recipient address: {address!r}")
    return address[2:].lower().zfill(64)


def _abi_uint256(value: int) -> str:
    """ABI-encode a uint256 as one 32-byte word (64 hex chars)."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 1 << 256:
        raise ValueError("Transfer amount must be a uint256")
    return f"{value:064x}"


def _assert_sponsored_challenge_time_left(expires: str | None) -> None:
    """Refuse a sponsored challenge too close to expiry for the server to cosign.

    The client caps ``valid_before`` at the challenge expiry, and a sponsoring
    server rejects transactions with less than
    ``MIN_REMAINING_VALIDITY_SECONDS`` of validity left, so signing such a
    challenge could only produce a rejected payment. Raises
    ``PaymentExpiredError`` before signing, so the HTTP transport returns the
    402 for the caller to retry, as it does for an already-expired challenge.
    """
    if not expires:
        return
    try:
        challenge_expiry = datetime.fromisoformat(expires.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return
    if challenge_expiry - time.time() < MIN_REMAINING_VALIDITY_SECONDS:
        raise PaymentExpiredError(expires) from ValueError(
            "Sponsored challenge expires in less than "
            f"{MIN_REMAINING_VALIDITY_SECONDS} seconds; request a new challenge"
        )


def _push_transaction_expiry(expires: str | None) -> str | None:
    """Leave time after inclusion to deliver a hash credential to the merchant."""
    if expires is None:
        return None
    try:
        deadline = datetime.fromisoformat(expires.replace("Z", "+00:00"))
        if deadline.tzinfo is None:
            raise ValueError("missing timezone")
    except ValueError as error:
        raise PaymentExpiredError(expires) from error
    if deadline.timestamp() - time.time() <= MIN_REMAINING_VALIDITY_SECONDS:
        raise PaymentExpiredError(expires)
    # _expiring_valid_before adds one second to the supplied expiry.
    return (deadline - timedelta(seconds=MIN_REMAINING_VALIDITY_SECONDS + 1)).isoformat()


def _expiring_valid_before(expires: str | None) -> int:
    """Return an expiring-nonce ``valid_before`` capped at the challenge expiry.

    ``valid_before`` is an exclusive whole-second bound, so the cap is the
    second after the (possibly fractional) expiry. The transaction then stays
    valid for as long as the challenge does.
    """
    valid_before = int(time.time()) + EXPIRING_NONCE_VALID_BEFORE_SECS
    if not expires:
        return valid_before
    try:
        challenge_expiry = datetime.fromisoformat(expires.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return valid_before
    return min(valid_before, int(challenge_expiry) + 1)


# ──────────────────────────────────────────────────────────────────
# Factory
# ──────────────────────────────────────────────────────────────────


def _tempo_method(
    account: TempoAccount | None = None,
    fee_payer: TempoAccount | None = None,
    chain_id: int | None | object = _CHAIN_ID_UNSET,
    rpc_url: str | None = None,
    root_account: str | None = None,
    currency: str | None = None,
    recipient: str | None = None,
    decimals: int = 6,
    client_id: str | None = None,
    currencies: Sequence[str] | None = None,
    fee_token: str | None = None,
    allowed_fee_tokens: Sequence[str] | None = None,
    max_atomic_amount: int | str | None = None,
    max_amount: str | Decimal | None = None,
    max_amount_decimals: int | None = None,
    expected_recipients: Sequence[str] | None = None,
    allowed_chain_ids: Sequence[int] | None = None,
    auto_swap: bool | AutoSwap = False,
    mode: ChargeMode | None = None,
    payer_fee_token: str | None = None,
    payer_fee_policy: Mapping[str, int] | None = None,
    http_client: httpx.AsyncClient | None = None,
    zone: Zone | None = None,
) -> TempoMethod:
    """Resolve and validate Tempo charge configuration shared by clients and servers.

    Args:
        account: Account for signing transactions (client-side).
        fee_payer: Account for co-signing sponsored transactions
            (server-side). When set, the server signs with domain
            ``0x78`` and broadcasts directly — no external fee payer
            service needed.
        chain_id: Tempo chain ID (default: 4217 for mainnet, use 42431
            for testnet). Resolves the RPC URL automatically from known chains.
        rpc_url: Tempo RPC endpoint URL. Overrides the URL resolved
            from ``chain_id``. When provided without ``chain_id``, the client
            pins itself to whatever chain that RPC reports. Defaults to mainnet
            if neither is set.
        root_account: Root account address for access key signing.
        currency: Deprecated for servers; use ``currencies=[currency]``.
            Restricts charges to this one currency. Mutually exclusive with
            ``currencies``.
        recipient: Default recipient address for server-issued charges. Not
            enforced when paying; use ``expected_recipients`` for that.
        decimals: Token decimal places for amount conversion (default: 6).
        client_id: Optional client identity for attribution memos.
        currencies: Ordered currency addresses a server accepts. Servers issue
            one charge offer per currency, in order. Replaces the defaults:
            OUSD then USDC.e on mainnet, OUSD then pathUSD on Moderato, and
            the single :func:`default_currency_for_chain` currency elsewhere.
            Duplicates are removed case-insensitively.
        fee_token: Token a local ``fee_payer`` pays gas in. Must also be in
            the allowed fee tokens. If omitted, the first allowed token the
            fee payer holds a balance of is used, else the first allowed.
            Independent of the charge currency. Requires ``fee_payer``.
        allowed_fee_tokens: Tokens a sponsored charge may pay gas in. A local
            ``fee_payer`` defaults to :func:`fee_tokens_for_chain` (OUSD, then
            USDC.e on mainnet, then pathUSD). A hosted fee payer picks its own token
            unless this is set, in which case its token must be in the list.
            Must contain at least one token.
        max_atomic_amount: Client-side cap on a charge's ``amount``, in base
            units of the challenge currency, as an int or a string of digits
            (e.g. ``1_000_000`` is 1.00 of a 6-decimal token). Includes splits,
            excludes network fees. Over-cap challenges are skipped during
            challenge selection and rejected before signing. Requires an
            explicit ``currency=`` or ``currencies=`` pin; challenges in any
            other currency are skipped and rejected, so the cap is always
            denominated in a currency the client chose.
        max_amount: Client-side cap in token units, as a decimal string or
            ``Decimal`` (e.g. ``"1.5"``), checked like ``max_atomic_amount``.
            Requires ``max_amount_decimals`` and a currency pin, like
            ``max_atomic_amount``. May be combined with ``max_atomic_amount``.
        max_amount_decimals: Token decimals used to convert ``max_amount`` to
            base units (TIP-20 tokens use 6). Challenges do not carry
            decimals, so this is required with ``max_amount``. A
            ``max_amount`` with more significant fractional digits is
            rejected rather than rounded; trailing zeros are accepted.
        expected_recipients: Client-side allowlist of recipient addresses. The
            primary recipient and every split recipient must be listed
            (case-insensitive). Other challenges are skipped during challenge
            selection and rejected before signing. An empty sequence rejects
            every charge.
        allowed_chain_ids: Client-side allowlist of chain IDs a charge may be
            paid on. The challenge's chain, or the client's pinned chain when
            the challenge omits one, must be listed. Combined with the
            ``chain_id``/``rpc_url`` pin, a charge must satisfy both. Other
            challenges are skipped during challenge selection and rejected
            before signing. An empty sequence rejects every charge.
        auto_swap: When the payer lacks the challenge currency, buy it through
            the Tempo stablecoin DEX from a fallback currency (OUSD, then
            USDC.e, then pathUSD) in the same transaction. ``True`` uses 1%
            slippage; pass :class:`AutoSwap` to prepend currencies, restrict
            them to ``token_in`` (``fallback=False``) or change the slippage.
            Raises :class:`InsufficientFundsError` when no currency can fund it.
            With ``expected_recipients``, it only buys a currency the client
            pinned or swaps from.
        mode: Settlement mode when paying (``"push"`` or ``"pull"``). ``None``
            pulls when the challenge's ``supportedModes`` allow it, else uses
            its first supported mode.
        http_client: httpx client for the payer's RPC calls, owned by the
            caller. Configure headers on it, such as a Tempo API key in
            ``tempo-api-key`` for the hosted RPC (https://api.tempo.xyz/rpc), and a
            timeout of at least 30 seconds for push-mode broadcasts.

    Returns:
        A configured TempoMethod instance.
    """
    chain_id_explicit = chain_id is not _CHAIN_ID_UNSET
    resolved_chain_id: int | None
    if chain_id is _CHAIN_ID_UNSET:
        resolved_chain_id = CHAIN_ID
    else:
        resolved_chain_id = cast("int | None", chain_id)

    rpc_url_explicit = rpc_url is not None
    if rpc_url is None:
        if resolved_chain_id is None:
            raise ValueError("chain_id or rpc_url is required")
        rpc_url = rpc_url_for_chain(resolved_chain_id)

    if currency is not None and currencies is not None:
        raise ValueError("pass currency= or currencies=, not both")
    currency_explicit = currency is not None or currencies is not None
    if currencies is not None:
        accepted = _resolve_currencies(currencies)
        currency = accepted[0]
    elif currency is not None:
        accepted = (currency,)
    else:
        currency = default_currency_for_chain(resolved_chain_id)
        accepted = default_currencies_for_chain(resolved_chain_id)

    if fee_token is not None and fee_payer is None:
        raise ValueError("fee_token can only be configured for a local fee_payer")
    if payer_fee_token is not None and (
        not isinstance(payer_fee_token, str)  # pyright: ignore[reportUnnecessaryIsInstance]
        or _ADDRESS_RE.fullmatch(payer_fee_token) is None
    ):
        raise ValueError(f"Invalid Tempo fee token address: {payer_fee_token!r}")
    if fee_token is not None and _ADDRESS_RE.fullmatch(fee_token) is None:
        raise ValueError(f"Invalid Tempo fee token address: {fee_token!r}")
    resolved_allowed_fee_tokens: tuple[str, ...] | None = None
    if allowed_fee_tokens is not None:
        if isinstance(allowed_fee_tokens, str):
            raise ValueError("allowed_fee_tokens must be a sequence of addresses")
        resolved_allowed_fee_tokens = tuple(allowed_fee_tokens)
        if not resolved_allowed_fee_tokens:
            raise ValueError("allowed_fee_tokens must contain at least one token")
        for token in resolved_allowed_fee_tokens:
            if not isinstance(token, str) or _ADDRESS_RE.fullmatch(token) is None:
                raise ValueError(f"Invalid Tempo fee token address: {token!r}")

    resolved_expected_recipients: tuple[str, ...] | None = None
    if expected_recipients is not None:
        if isinstance(expected_recipients, str):
            raise ValueError("expected_recipients must be a sequence of addresses")
        resolved_expected_recipients = tuple(expected_recipients)
        for address in resolved_expected_recipients:
            if not isinstance(address, str) or _ADDRESS_RE.fullmatch(address) is None:
                raise ValueError(f"Invalid Tempo recipient address: {address!r}")

    method = TempoMethod(
        account=account,
        fee_payer=fee_payer,
        rpc_url=rpc_url,
        chain_id=resolved_chain_id,
        root_account=root_account,
        currency=currency,
        recipient=recipient,
        decimals=decimals,
        client_id=client_id,
        currencies=accepted,
        fee_token=fee_token,
        allowed_fee_tokens=resolved_allowed_fee_tokens,
        max_atomic_amount=max_atomic_amount,
        max_amount=max_amount,
        max_amount_decimals=max_amount_decimals,
        expected_recipients=resolved_expected_recipients,
        allowed_chain_ids=allowed_chain_ids,
        auto_swap=AutoSwap() if auto_swap is True else auto_swap or None,
        mode=mode,
        payer_fee_token=payer_fee_token,
        payer_fee_policy=payer_fee_policy,
        http_client=http_client,
        zone=zone,
    )
    if (max_atomic_amount is not None or max_amount is not None) and not currency_explicit:
        raise ValueError(_CAPS_REQUIRE_CURRENCY_PIN)
    method._chain_id_explicit = chain_id_explicit
    method._currency_explicit = currency_explicit
    method._rpc_url_explicit = rpc_url_explicit
    method._follow_challenge_chain = not chain_id_explicit and not rpc_url_explicit
    return method


def charge(
    *,
    account: TempoAccount,
    chain_id: int | None | object = _CHAIN_ID_UNSET,
    rpc_url: str | None = None,
    root_account: str | None = None,
    currency: str | None = None,
    currencies: Sequence[str] | None = None,
    client_id: str | None = None,
    max_atomic_amount: int | str | None = None,
    max_amount: str | Decimal | None = None,
    max_amount_decimals: int | None = None,
    expected_recipients: Sequence[str] | None = None,
    allowed_chain_ids: Sequence[int] | None = None,
    auto_swap: bool | AutoSwap = False,
    mode: ChargeMode | None = None,
    fee_token: str | None = None,
    fee_policy: Mapping[str, int] | None = None,
    http_client: httpx.AsyncClient | None = None,
    zone: Zone | None = None,
) -> ClientMethod:
    """Create the client method that pays Tempo charge challenges.

    It signs a TIP-20 transfer (type ``0x76`` transaction with an expiring nonce)
    for each challenge it accepts. Options are described on :func:`_tempo_method`:
    ``currency``/``currencies`` pin the currencies it pays, and the charge policy
    (``max_atomic_amount``, ``max_amount``, ``expected_recipients``,
    ``allowed_chain_ids`` and the ``chain_id``/``rpc_url`` pin) skips other
    challenges during selection and rejects them before signing. ``auto_swap``
    buys a missing charge currency through the stablecoin DEX.

    ``mode`` chooses how a charge settles: ``"pull"`` sends the signed
    transaction for the server to broadcast, ``"push"`` broadcasts it and sends
    its hash. By default the client pulls when the challenge's
    ``supportedModes`` allow it and otherwise pushes; an explicit mode the
    challenge does not support fails. Zero-amount charges are paid with a
    signed EIP-712 proof, without a transaction.

    ``fee_token`` is the token the payer pays the transaction fee in when the
    challenge is not fee-sponsored. Set it for an access key whose spending
    limits do not cover the default fee token, such as a key limited to OUSD
    paying a USDC.e charge. By default the fee is paid as mppx pays it: in the
    payer's fee-token preference, else in the charge currency when it covers
    the payment plus gas, else in another supported fee token that covers gas.

    ``fee_policy`` overrides payer-owned ``max_fee_per_gas``,
    ``max_priority_fee_per_gas`` and ``max_total_fee`` ceilings for unsponsored
    payments. Values use attodollars per gas and attodollars, respectively.
    Defaults use the chain's per-gas sponsorship ceilings and a 0.1 USD total
    budget covering the static gas floor. Excessive RPC quotes and worst-case
    total fees are rejected before signing; priority
    fees are capped. These budgets are separate from the transferred amount.

    ``http_client`` carries every RPC call the payer makes, as mppx's
    ``getClient`` does. The caller owns it. Set a Tempo API key on it for
    the hosted RPC: ``httpx.AsyncClient(headers={"tempo-api-key": key}, timeout=30)``
    with ``rpc_url="https://api.tempo.xyz/rpc"``. Give it a timeout of at least
    30 seconds: push mode waits on ``eth_sendRawTransactionSync`` for the receipt,
    and httpx's 5 second default can end a payment in ``PaymentOutcomeUnknownError``.

    ``zone`` pays from a Zone balance instead of the account's Tempo balance when
    a challenge accepts that Zone (``methodDetails.zones``); see :class:`Zone`.
    If the withdrawal does not settle in time, it raises
    :class:`~mpp.errors.ZoneSettlementPendingError`; passing its ``challenge`` to
    the same method's ``create_credential`` resumes the withdrawal instead of
    paying again, while a new request's fresh challenge would withdraw again.

    Example:
        from mpp.client import Mpp
        from mpp.methods.tempo import TempoAccount
        from mpp.methods.tempo import client as tempo

        account = TempoAccount.from_key("0x...")
        async with Mpp(methods=[tempo.charge(account=account)]) as client:
            response = await client.get("https://api.example.com/resource")
    """
    return _client_method(
        _tempo_method(
            account=account,
            chain_id=chain_id,
            rpc_url=rpc_url,
            root_account=root_account,
            currency=currency,
            currencies=currencies,
            client_id=client_id,
            max_atomic_amount=max_atomic_amount,
            max_amount=max_amount,
            max_amount_decimals=max_amount_decimals,
            expected_recipients=expected_recipients,
            allowed_chain_ids=allowed_chain_ids,
            auto_swap=auto_swap,
            mode=mode,
            payer_fee_token=fee_token,
            payer_fee_policy=fee_policy,
            http_client=http_client,
            zone=zone,
        )
    )


def _client_method(method: TempoMethod) -> ClientMethod:
    """Wrap a configured :class:`TempoMethod` as the Tempo charge client method.

    Challenges in currencies other than the pinned ones are not selected.
    """
    from mpp.methods.tempo.schemas import charge as definition
    from mpp.runtime import AttemptOutcome, ClientMethod, CredentialParams

    pinned = {pin.lower() for pin in method._pinned_currencies()}

    async def create_credential(params: CredentialParams) -> str:
        origin = _request_origin(params.request)
        credential = await method.create_credential(params.challenge, origin=origin)
        attempt = params.attempt
        if attempt is not None and method._late_zone_withdrawal(credential) is not None:
            # Same-terms Challenges stay blocked while the outcome is unknown. Once the
            # server accepts the late credential, the withdrawal has paid once, so the
            # next Challenge with its terms is a new payment.
            async def settle(outcome: AttemptOutcome) -> bool:
                if outcome.status == "accepted":
                    key = method._late_zone_withdrawal(credential)
                    if key is not None:
                        del method._zone_withdrawals[key]
                return True

            attempt.settle = settle
        return credential.to_authorization()

    def in_pinned_currency(challenge: Challenge) -> bool:
        currency = challenge.request.get("currency")
        return not pinned or (isinstance(currency, str) and currency.lower() in pinned)

    # Without a request, a settlement kept for the origin that issued an earlier
    # withdrawal counts whoever asks; the runtime also checks the request, for its origin.
    def can_handle_challenge(challenge: Challenge) -> bool:
        return in_pinned_currency(challenge) and method._can_handle(
            challenge, origin=None, any_origin=True
        )

    def can_handle_request(challenge: Challenge, request: Any) -> bool:
        return in_pinned_currency(challenge) and method.can_handle_challenge(
            challenge, origin=_request_origin(request)
        )

    def rejection_reason(challenge: Challenge) -> str | None:
        if not in_pinned_currency(challenge):
            currency = challenge.request.get("currency")
            offered = token_label(currency) if isinstance(currency, str) else repr(currency)
            accepted = ", ".join(token_label(pin) for pin in method._pinned_currencies())
            return f"currency {offered} is not one of the client's currencies: {accepted}"
        return method._rejection_reason(challenge, origin=None, any_origin=True)

    async def spending_fee(challenge: Challenge, request: Any) -> int:
        return await method.spending_fee(challenge, origin=_request_origin(request))

    return ClientMethod(
        method=definition,
        create_credential=create_credential,
        can_handle_challenge=can_handle_challenge,
        can_handle_request=can_handle_request,
        transaction_hash=method.transaction_hash,
        spending_fee=spending_fee,
        rejection_reason=rejection_reason,
    )


def _request_origin(request: Any) -> str | None:
    """The origin of the HTTP request that received a challenge, or ``None`` when unknown.

    Over HTTP ``request`` is an ``httpx.Request``; other transports (MCP) pass none.
    Only an HTTP(S) URL has an origin that tells two servers apart: every other scheme
    has the opaque origin ``"null"``, so it never counts as known (mppx).
    """
    url = getattr(request, "url", None)
    scheme = getattr(url, "scheme", None)
    host = getattr(url, "host", None)
    if not isinstance(scheme, str) or not isinstance(host, str) or not host:
        return None
    if scheme.lower() not in ("http", "https"):
        return None
    port = getattr(url, "port", None)
    netloc = f"[{host}]" if ":" in host else host
    return f"{scheme.lower()}://{netloc.lower()}" + (f":{port}" if isinstance(port, int) else "")


def _abi_words(*args: str | int) -> str:
    """ABI-encode static address and uint arguments as hex words."""
    return "".join(
        (arg.removeprefix("0x").lower() if isinstance(arg, str) else f"{arg:x}").zfill(64)
        for arg in args
    )


def _resolve_currencies(currencies: Sequence[str]) -> tuple[str, ...]:
    """Validate and deduplicate an ordered currency list, preserving order."""
    if isinstance(currencies, str):
        raise ValueError("currencies must be a sequence of addresses, not a string")
    seen: set[str] = set()
    resolved: list[str] = []
    for currency in currencies:
        if not isinstance(currency, str) or _ADDRESS_RE.fullmatch(currency) is None:
            raise ValueError(f"Invalid Tempo currency address: {currency!r}")
        key = currency.lower()
        if key not in seen:
            seen.add(key)
            resolved.append(currency)
    if not resolved:
        raise ValueError("currencies must contain at least one currency")
    return tuple(resolved)


def _challenge_chain_id(request: dict[str, Any]) -> int | None:
    """Return the challenge's numeric ``methodDetails.chainId``, ignoring other values."""
    method_details = request.get("methodDetails")
    chain_id = method_details.get("chainId") if is_dict(method_details) else None
    if chain_id is None:
        return None
    try:
        return int(chain_id)
    except (TypeError, ValueError):
        return None


def _server_memo(method_details: Any) -> str | None:
    """Return ``methodDetails.memo`` when it is a valid 32-byte hex string."""
    if not is_dict(method_details):
        return None
    raw = method_details.get("memo")
    if not isinstance(raw, str) or not raw:
        return None
    hex_str = raw[2:] if raw.startswith(("0x", "0X")) else raw
    if len(hex_str) != 64:
        return None
    try:
        parsed = bytes.fromhex(hex_str)
    except ValueError:
        return None
    return "0x" + parsed.hex()


def _has_server_memo(method_details: Any) -> bool:
    """Return whether a challenge's ``methodDetails`` sets a server ``memo``.

    Every payer of the route shares that memo, so it can't bind a pushed transfer
    to the client that claims it: servers refuse push for such a challenge.
    """
    return is_dict(method_details) and method_details.get("memo") is not None


def _parse_max_atomic_amount(value: int | str) -> int:
    """Validate a base-unit cap given as a non-negative int or a string of digits."""
    if isinstance(value, str) and _ATOMIC_AMOUNT_RE.fullmatch(value):
        return int(value)
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    raise ValueError("max_atomic_amount must be a non-negative integer or digit string")


def _parse_max_amount(value: str | Decimal, decimals: int, *, intent: str = "charge") -> int:
    """Convert a token-unit cap to base units exactly.

    Rejects significant fractional digits beyond ``decimals`` instead of
    rounding, so the conversion can never raise the cap. Trailing zeros are
    accepted.
    """
    if isinstance(decimals, bool) or not isinstance(decimals, int) or decimals < 0:
        raise ValueError("max_amount_decimals must be a non-negative integer")
    if not isinstance(value, str | Decimal):
        raise ValueError(
            "max_amount must be a decimal string or Decimal in token units; "
            "use max_atomic_amount for base units"
        )
    try:
        parsed = Decimal(value.strip() if isinstance(value, str) else value)
    except InvalidOperation:
        raise ValueError(f"Invalid max_amount: {value!r}") from None
    sign, digits, exponent = parsed.as_tuple()
    if sign or not isinstance(exponent, int):
        raise ValueError("max_amount must be a finite, non-negative amount")
    coefficient = int("".join(map(str, digits)))
    shift = exponent + decimals
    if shift >= 0:
        return coefficient * 10**shift
    atomic, remainder = divmod(coefficient, 10**-shift)
    if remainder:
        raise ValueError(
            f"Tempo {intent} max_amount {value} has more fractional digits "
            f"than {decimals} decimals allow."
        )
    return atomic


_SESSION_EXPORTS = ("session", "session_manager")


def __getattr__(name: str) -> Any:
    """Lazily load the session client (``session``, ``session_manager``)."""
    if name in _SESSION_EXPORTS:
        from mpp.methods.tempo.session import client as session_client

        value = getattr(session_client, name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
