"""Fee-token selection for Tempo transactions, as mppx's ``tempo/internal/fee-token.ts``.

Balance and preference reads are passed in as callables so each caller keeps
its own RPC transport.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence

from mpp.methods.tempo._defaults import DEFAULT_CURRENCIES, OUSD, PATH_USD

# Reads a token's balance for the account; raises when it cannot be read.
BalanceOf = Callable[[str], Awaitable[int]]

# Attodollars (Tempo gas price units) per base unit of a 6-decimal TIP-20 stablecoin.
_ATTODOLLARS_PER_UNIT = 10**12

# Gas budget, in base units, assumed for a transaction that is not prepared yet:
# the default fee payer policy's ``max_total_fee`` (0.05 USD).
DEFAULT_FEE_BUDGET = 50_000

# The FeeManager precompile, which stores each account's fee-token preference.
FEE_MANAGER = "0xfeEC000000000000000000000000000000000000"
# keccak256("userTokens(address)")[:4]
USER_TOKENS_SELECTOR = "ed498fa8"


def _unique(tokens: Iterable[str | None]) -> tuple[str, ...]:
    result: list[str] = []
    for token in tokens:
        if token and all(token.lower() != t.lower() for t in result):
            result.append(token)
    return tuple(result)


def fee_budget(gas: int | None, max_fee_per_gas: int | None) -> int | None:
    """The most a transaction can charge for gas, in base units of a TIP-20 stablecoin.

    ``gas * max_fee_per_gas`` rounded up from attodollars, or ``None`` when
    either is missing or not positive.
    """
    if gas is None or max_fee_per_gas is None or gas <= 0 or max_fee_per_gas <= 0:
        return None
    return (gas * max_fee_per_gas + _ATTODOLLARS_PER_UNIT - 1) // _ATTODOLLARS_PER_UNIT


def default_fee_tokens(chain_id: int | None) -> tuple[str, ...]:
    """Supported fee tokens in priority order: OUSD, the chain's default currency, then pathUSD."""
    return _unique((OUSD, DEFAULT_CURRENCIES.get(chain_id or 0), PATH_USD))


def access_key_fee_tokens(chain_id: int | None) -> tuple[str, ...]:
    """Fee tokens tried for an access key's machine-token charge: pathUSD, then the chain default.

    OUSD is left out because a key's spending limits may not cover it.
    """
    return _unique((PATH_USD, DEFAULT_CURRENCIES.get(chain_id or 0)))


def fallback_fee_token(tokens: Sequence[str]) -> str | None:
    """The fee token used when no candidate's balance can be confirmed.

    OUSD leads the default candidates, but a payer that holds only pathUSD must
    keep paying in pathUSD when balance reads fail, so pathUSD is preferred over
    a leading OUSD.
    """
    if not tokens:
        return None
    if tokens[0].lower() == OUSD.lower():
        return next((t for t in tokens if t.lower() == PATH_USD.lower()), tokens[0])
    return tokens[0]


async def resolve_fee_token(
    tokens: Sequence[str],
    balance_of: BalanceOf,
    min_balance: int | None = None,
    *,
    min_balance_is_estimate: bool = False,
) -> str | None:
    """Pick a funded fee token from ``tokens``, in order.

    With ``min_balance`` (the transaction's gas budget), the first token whose
    balance covers it, then the first with any balance. Without it, the first
    token with any balance. A balance known to be below the budget fails the
    preflight, so when another balance could not be read an unread token
    beats it: the fallback (:func:`fallback_fee_token`) when its own balance
    could not be read, else the first unread token. With
    ``min_balance_is_estimate``, ``min_balance`` is a fixed estimate made before
    gas estimation, so a funded balance below it may still pay: the largest one
    is kept over an unread token other than the fallback, as mppx's
    ``minBalanceIsEstimate``.
    With nothing funded, the fallback, unless its balance was read as zero while
    another balance could not be read: then the first token whose balance could
    not be read.
    """
    tokens = _unique(tokens)
    funded: str | None = None
    # The largest funded balance below an estimated budget: the likeliest to pay.
    largest: str | None = None
    largest_balance = 0
    unread: list[str] = []
    empty: set[str] = set()
    for token in tokens:
        try:
            balance = await balance_of(token)
        except Exception:
            unread.append(token.lower())
            continue
        if balance <= 0:
            empty.add(token.lower())
            continue
        if min_balance is None or balance >= min_balance:
            return token
        funded = funded or token
        if balance > largest_balance:
            largest, largest_balance = token, balance
    fallback = fallback_fee_token(tokens)
    first_unread = next((t for t in tokens if unread and t.lower() == unread[0]), None)
    if funded is not None:
        best = (largest or funded) if min_balance_is_estimate else funded
        if first_unread is None:
            return best
        if fallback and fallback.lower() in unread:
            return fallback
        return best if min_balance_is_estimate else first_unread
    if first_unread and fallback and fallback.lower() in empty:
        return first_unread
    return fallback


async def access_key_fee_token(
    *,
    amount: int,
    balance_of: BalanceOf,
    chain_id: int | None,
    currency: str,
    limits: Callable[[], Awaitable[Mapping[str, int] | None]],
) -> str | None:
    """The fee token for an access key's charge that needs no swap.

    The chain charges a key's fees to its spending limit in the fee token, so a
    token is usable when the root's balance and the key's remaining limit
    (``limits``, lowercase token to limit, ``None`` for a key without limits)
    both cover what it pays: ``amount`` plus :data:`DEFAULT_FEE_BUDGET`
    for the charge currency, the budget for another token. A balance or limit
    that cannot be read (``limits`` raises, or leaves a token out) may cover
    it. Picks the currency, when it is one of :func:`default_fee_tokens`, if
    known usable, else the first known-usable other token of
    :func:`access_key_fee_tokens`, else the first that may be usable in the
    same order, else the currency. Returns ``None`` for any other currency,
    leaving the choice to the chain.
    """
    currency_fee_token = next(
        (t for t in default_fee_tokens(chain_id) if t.lower() == currency.lower()), None
    )
    if currency_fee_token is None:
        return None
    try:
        spendable: Mapping[str, int] | None = await limits()
        key_read = True
    except Exception:
        spendable, key_read = None, False

    async def usable(token: str, need: int) -> bool | None:
        """Whether ``token`` covers ``need``: ``None`` when that is unknown."""
        known = True
        if not key_read or (spendable is not None and token.lower() not in spendable):
            known = False
        elif spendable is not None and spendable[token.lower()] < need:
            return False
        try:
            if await balance_of(token) < need:
                return False
        except Exception:
            known = False
        return True if known else None

    others = [t for t in access_key_fee_tokens(chain_id) if t.lower() != currency_fee_token.lower()]
    maybe: str | None = None
    for token in [currency_fee_token, *others]:
        need = amount + DEFAULT_FEE_BUDGET if token is currency_fee_token else DEFAULT_FEE_BUDGET
        result = await usable(token, need)
        if result:
            return token
        if result is None and maybe is None:
            maybe = token
    return maybe or currency_fee_token


def user_token_call(account: str) -> dict[str, str]:
    """The ``eth_call`` request that reads ``account``'s fee-token preference."""
    return {
        "to": FEE_MANAGER,
        "data": "0x" + USER_TOKENS_SELECTOR + account.removeprefix("0x").lower().zfill(64),
    }


def decode_user_token(result: str) -> str | None:
    """Decode a ``userTokens`` result: the preferred token, or ``None`` when unset.

    Raises:
        ValueError: When the result is not one ABI word.
    """
    word = result.removeprefix("0x")
    if len(word) != 64:
        raise ValueError("userTokens returned a malformed result")
    address = int(word, 16)
    if address >> 160:
        raise ValueError("userTokens returned a malformed address")
    return None if address == 0 else "0x" + word[24:]


async def payer_fee_token(
    *,
    amount: int | None,
    balance_of: BalanceOf,
    chain_id: int | None,
    currency: str,
    user_token: Callable[[], Awaitable[str | None]],
) -> str | None:
    """The fee token for a transaction whose payer pays its own fees.

    Picks the token the chain would charge without one: the payer's fee-token
    preference (``user_token``, ``None`` when unset), else the payment currency
    when it is one of :func:`default_fee_tokens`. Returns ``None`` for any other
    currency, or when the preference cannot be read, leaving the choice to the
    chain. When the payer's balance of the currency does not cover ``amount``
    plus :data:`DEFAULT_FEE_BUDGET`, returns the first other default fee token
    whose balance covers the budget.
    """
    try:
        preferred = await user_token()
    except Exception:
        return None
    if preferred:
        return preferred
    fee_tokens = default_fee_tokens(chain_id)
    currency_fee_token = next((t for t in fee_tokens if t.lower() == currency.lower()), None)
    if currency_fee_token is None or amount is None:
        return currency_fee_token
    # Paying gas in the payment currency needs the amount plus gas. When the
    # payer's balance does not cover both, pay gas in the first supported fee
    # token whose balance covers it.
    try:
        balance = await balance_of(currency_fee_token)
    except Exception:
        return currency_fee_token
    if balance >= amount + DEFAULT_FEE_BUDGET:
        return currency_fee_token
    for token in fee_tokens:
        if token.lower() == currency_fee_token.lower():
            continue
        try:
            if await balance_of(token) >= DEFAULT_FEE_BUDGET:
                return token
        except Exception:
            continue
    return currency_fee_token
