"""Tempo charge for clients.

:func:`charge` returns the :class:`~mpp.runtime.ClientMethod` that pays Tempo
charge challenges; :class:`TempoMethod` implements its credential creation.
"""

from __future__ import annotations

import asyncio
import json as json
import math
import re as re
import time as time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC as UTC
from datetime import datetime as datetime
from datetime import timedelta as timedelta
from decimal import Decimal
from decimal import InvalidOperation as InvalidOperation
from typing import TYPE_CHECKING, Any, cast

import rfc8785 as rfc8785

from mpp import Challenge, Credential
from mpp import _body_digest as _body_digest
from mpp._deprecation import warn_deprecated
from mpp._parsing import MAX_AUTHORIZATION_SIZE as MAX_AUTHORIZATION_SIZE
from mpp._parsing import assert_not_legacy_unicode_escaped
from mpp._spend_fee import fee_limit as fee_limit
from mpp._typing import is_dict, is_list
from mpp.address import Address
from mpp.amount import Amount
from mpp.errors import (
    PaymentExpiredError,
    PaymentOutcomeUnknownError,
    ZoneSettlementPendingError,
)
from mpp.errors import ZoneWithdrawalBouncedError as ZoneWithdrawalBouncedError
from mpp.methods.tempo import _machine_token as _machine_token
from mpp.methods.tempo import _zone as _zones
from mpp.methods.tempo._attribution import encode as encode_attribution
from mpp.methods.tempo._client_policy import _ATOMIC_AMOUNT_RE as _ATOMIC_AMOUNT_RE
from mpp.methods.tempo._client_policy import (
    MAX_AMOUNT_DECIMALS_DEPRECATED,
    _challenge_chain_id,
    _has_server_memo,
    _parse_max_atomic_amount,
    _resolve_currencies,
    _resolve_max_amount,
    _server_memo,
)
from mpp.methods.tempo._client_policy import (
    _check_recipient_addresses as _check_recipient_addresses,
)
from mpp.methods.tempo._client_transaction import _ACCOUNT_KEYCHAIN as _ACCOUNT_KEYCHAIN
from mpp.methods.tempo._client_transaction import _GET_KEY_SELECTOR as _GET_KEY_SELECTOR
from mpp.methods.tempo._client_transaction import (
    _GET_REMAINING_LIMIT_SELECTOR as _GET_REMAINING_LIMIT_SELECTOR,
)
from mpp.methods.tempo._client_transaction import (
    _PLACEHOLDER_HASH,
    _abi_words,
    _assert_credential_fits,
    _assert_rpc_chain_id,
    _assert_sponsored_challenge_time_left,
    _push_transaction_expiry,
    _send_raw_transaction_sync,
)
from mpp.methods.tempo._client_transaction import _abi_address as _abi_address
from mpp.methods.tempo._client_transaction import _abi_uint256 as _abi_uint256
from mpp.methods.tempo._client_transaction import _expiring_valid_before as _expiring_valid_before
from mpp.methods.tempo._client_zone import _BLOCK_HASH_RE as _BLOCK_HASH_RE
from mpp.methods.tempo._client_zone import _ZONE_BACKGROUND_READS as _ZONE_BACKGROUND_READS
from mpp.methods.tempo._client_zone import _ZONE_GAS_MARGIN as _ZONE_GAS_MARGIN
from mpp.methods.tempo._client_zone import _ZONE_LATE_TAG_LOOKUP as _ZONE_LATE_TAG_LOOKUP
from mpp.methods.tempo._client_zone import _ZONE_RECEIPT_FIRST_LOOKUP as _ZONE_RECEIPT_FIRST_LOOKUP
from mpp.methods.tempo._client_zone import (
    _ZONE_RECEIPT_RECOVERY_TIMEOUT as _ZONE_RECEIPT_RECOVERY_TIMEOUT,
)
from mpp.methods.tempo._client_zone import (
    _ZONE_RECEIPT_REFRESH_TIMEOUT as _ZONE_RECEIPT_REFRESH_TIMEOUT,
)
from mpp.methods.tempo._client_zone import _ZONE_SUBMISSION_MARGIN as _ZONE_SUBMISSION_MARGIN
from mpp.methods.tempo._client_zone import (
    _assert_zone_chain,
    _assert_zone_parent_chain,
    _zone_challenge_expired,
    _ZoneSend,
    _ZoneWithdrawal,
)
from mpp.methods.tempo._client_zone import _hold_zone_withdrawal as _hold_zone_withdrawal
from mpp.methods.tempo._client_zone import _parse_expires as _parse_expires
from mpp.methods.tempo._client_zone import _recover_zone_receipt as _recover_zone_receipt
from mpp.methods.tempo._client_zone import _zone_block_hash as _zone_block_hash
from mpp.methods.tempo._client_zone import _zone_hold_over as _zone_hold_over
from mpp.methods.tempo._client_zone import _zone_included_block as _zone_included_block
from mpp.methods.tempo._client_zone import _zone_past_redemption as _zone_past_redemption
from mpp.methods.tempo._client_zone import _zone_route as _zone_route
from mpp.methods.tempo._client_zone import _zone_sender_tags as _zone_sender_tags
from mpp.methods.tempo._client_zone import _zone_settlement_timeout as _zone_settlement_timeout
from mpp.methods.tempo._client_zone import (
    _zone_settles_before_expiry as _zone_settles_before_expiry,
)
from mpp.methods.tempo._client_zone import _zone_submission_failed as _zone_submission_failed
from mpp.methods.tempo._client_zone import _zone_terms as _zone_terms
from mpp.methods.tempo._client_zone import _zone_time_left as _zone_time_left
from mpp.methods.tempo._client_zone import _zone_valid_before as _zone_valid_before
from mpp.methods.tempo._client_zone import (
    _zone_withdrawal_from_receipt as _zone_withdrawal_from_receipt,
)
from mpp.methods.tempo._client_zone import _zone_withdrawal_key as _zone_withdrawal_key
from mpp.methods.tempo._client_zone import _zone_withdrawal_read as _zone_withdrawal_read
from mpp.methods.tempo._defaults import (
    CHAIN_ID,
    OUSD,
    PATH_USD,
    RPC_URL,
    USDC,
    default_currencies_for_chain,
    default_currency_for_chain,
    rpc_url_for_chain,
    token_label,
)
from mpp.methods.tempo._defaults import MACH as MACH
from mpp.methods.tempo._defaults import fee_tokens_for_chain as fee_tokens_for_chain
from mpp.methods.tempo._fee_token import DEFAULT_FEE_BUDGET as DEFAULT_FEE_BUDGET
from mpp.methods.tempo._fee_token import access_key_fee_tokens as access_key_fee_tokens
from mpp.methods.tempo._fee_token import decode_user_token as decode_user_token
from mpp.methods.tempo._fee_token import default_fee_tokens as default_fee_tokens
from mpp.methods.tempo._fee_token import payer_fee_token as payer_fee_token
from mpp.methods.tempo._fee_token import resolve_fee_token as resolve_fee_token
from mpp.methods.tempo._fee_token import user_token_call as user_token_call
from mpp.methods.tempo._rpc import _rpc_call, _tip20_balance
from mpp.methods.tempo._rpc import estimate_gas as estimate_gas
from mpp.methods.tempo._simulation import simulation_error as simulation_error
from mpp.methods.tempo.fee_payer_policy import (
    MIN_REMAINING_VALIDITY_SECONDS as MIN_REMAINING_VALIDITY_SECONDS,
)
from mpp.methods.tempo.fee_payer_policy import _get_payer_policy as _get_payer_policy
from mpp.methods.tempo.fee_payer_policy import get_policy as get_policy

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


async def _find_auto_swap_calls(  # pyright: ignore[reportUnusedFunction]  # transaction, session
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
    # ``max_amount`` is an :class:`~mpp.amount.Amount`, or token units (a string or
    # Decimal) with the deprecated ``max_amount_decimals``.
    # Caps are validated at construction and read on every check. ``None``
    # disables a check.
    max_atomic_amount: int | str | None = field(default=None, kw_only=True)
    max_amount: str | Decimal | Amount | None = field(default=None, kw_only=True)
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
        if self.max_amount_decimals is not None:
            warn_deprecated(MAX_AMOUNT_DECIMALS_DEPRECATED)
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
            max_token = _resolve_max_amount(self.max_amount, self.max_amount_decimals).atomic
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
            # Parsed as credential creation parses it, so an offer it would refuse is skipped.
            if not Amount.parse(challenge.request.get("amount", "")).is_zero:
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
        amount = Amount.parse(request["amount"])
        if amount.is_zero:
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
            amount=amount,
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

    async def spending_fee(self, challenge: Challenge, origin: str | None = None) -> int:
        """Return what paying ``challenge`` costs on top of its amount: the Zone withdrawal fee
        when a Zone pays it, else 0.

        The client's spending options count it with the amount, and check again a withdrawal
        whose fee rose above the one they counted before it is sent.
        """
        request = challenge.request
        if (
            self.zone is None
            or challenge.intent != "charge"
            or Amount.parse(request["amount"]).is_zero
        ):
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

    # Defined in private modules by concern; imported here so they bind as methods.
    from mpp.methods.tempo._client_policy import (
        _check_allowed_chain_id,
        _check_amount_caps,
        _check_charge_policy,
        _check_expected_recipients,
    )
    from mpp.methods.tempo._client_transaction import (
        _access_key_limits,
        _build_tempo_transfer,
        _encode_transfer,
        _encode_transfer_with_memo,
        _find_machine_token_route,
        _find_swap_calls,
        _resolve_supported_fee_token,
        _supported_fee_tokens,
    )
    from mpp.methods.tempo._client_zone import (
        _create_zone_credential,
        _derive_zone_sender_tags,
        _get_zone_chain_id,
        _pin_zone_search_start,
        _request_zone_withdrawal,
        _settle_zone_withdrawal,
        _zone_may_pay,
        _zone_payment,
        _zone_withdrawal_fee,
    )
    from mpp.methods.tempo._client_zone_lookup import (
        _find_zone_withdrawal,
        _late_zone_withdrawal,
        _look_up_unredeemable_zone_withdrawal,
        _look_up_zone_withdrawal,
        _other_terms_zone_withdrawal,
        _reconcile_zone_withdrawals,
        _resolve_unredeemable_zone_withdrawal,
    )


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
    max_amount: str | Decimal | Amount | None = None,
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
        max_amount: Client-side cap as an :class:`~mpp.amount.Amount`, such as
            ``Amount.from_units("1.5", decimals=6)``, checked like ``max_atomic_amount``.
            Requires a currency pin, like ``max_atomic_amount``. May be combined with
            ``max_atomic_amount``. A decimal string or ``Decimal`` in token units is still
            accepted with ``max_amount_decimals``; a value with more significant fractional
            digits than the decimals allow is rejected rather than rounded, and trailing
            zeros are accepted.
        max_amount_decimals: Deprecated: pass ``max_amount`` as an ``Amount`` instead. The
            token decimals (TIP-20 tokens use 6) that convert a string or ``Decimal``
            ``max_amount`` to base units. Passing it emits a ``DeprecationWarning``.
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
        or not Address.is_valid(payer_fee_token)
    ):
        raise ValueError(f"Invalid Tempo fee token address: {payer_fee_token!r}")
    if fee_token is not None and not Address.is_valid(fee_token):
        raise ValueError(f"Invalid Tempo fee token address: {fee_token!r}")
    resolved_allowed_fee_tokens: tuple[str, ...] | None = None
    if allowed_fee_tokens is not None:
        if isinstance(allowed_fee_tokens, str):
            raise ValueError("allowed_fee_tokens must be a sequence of addresses")
        resolved_allowed_fee_tokens = tuple(allowed_fee_tokens)
        if not resolved_allowed_fee_tokens:
            raise ValueError("allowed_fee_tokens must contain at least one token")
        for token in resolved_allowed_fee_tokens:
            if not isinstance(token, str) or not Address.is_valid(token):
                raise ValueError(f"Invalid Tempo fee token address: {token!r}")

    resolved_expected_recipients: tuple[str, ...] | None = None
    if expected_recipients is not None:
        if isinstance(expected_recipients, str):
            raise ValueError("expected_recipients must be a sequence of addresses")
        resolved_expected_recipients = tuple(expected_recipients)
        for address in resolved_expected_recipients:
            if not isinstance(address, str) or not Address.is_valid(address):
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
    max_amount: str | Decimal | Amount | None = None,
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
        from mpp.client import PaymentClient
        from mpp.methods.tempo import TempoAccount
        from mpp.methods.tempo import client as tempo

        account = TempoAccount.from_key("0x...")
        async with PaymentClient(
            methods=[tempo.charge(account=account)], allowed_origins=["https://api.example.com"]
        ) as client:
            response = await client.fetch("https://api.example.com/resource")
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


_SESSION_EXPORTS = ("session", "session_manager")


def __getattr__(name: str) -> Any:
    """Lazily load the session client (``session``, ``session_manager``)."""
    if name in _SESSION_EXPORTS:
        from mpp.methods.tempo.session import client as session_client

        value = getattr(session_client, name)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
