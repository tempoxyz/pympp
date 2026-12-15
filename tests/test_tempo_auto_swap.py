"""Tempo charge auto-swap: buying a missing currency through the stablecoin DEX."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
import rlp

from mpp import Challenge
from mpp.methods.tempo import CHAIN_ID, MACH, OUSD, PATH_USD, TESTNET_CHAIN_ID, USDC, TempoAccount
from mpp.methods.tempo._fee_token import DEFAULT_FEE_BUDGET, FEE_MANAGER
from mpp.methods.tempo.client import (
    AutoSwap,
    InsufficientFundsError,
    TransactionError,
    _tempo_method,
)
from mpp.methods.tempo.intents import STABLECOIN_DEX, _validate_normalized_calls
from mpp.methods.tempo.schemas import ChargeRequest

ACCOUNT = TempoAccount.from_key("0x" + "01" * 32)
RECIPIENT = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"
CURRENCY = "0x20c0000000000000000000000000000000000001"
# A TIP-20 outside the default fee tokens, for swaps that must not pay the fee.
NON_FEE_TOKEN = "0x20c0000000000000000000000000000000000002"
AMOUNT = 1_000_000
ROOT = "0x975937feafc6869a260c176854dda8764a78e122"
ACCOUNT_KEYCHAIN = "0xaAAAaaAA00000000000000000000000000000000"


# With a 1_000_000 gas limit, this gas price makes the fee 1_000 token units.
GAS_PRICE = 10**9
FEE = 1_000


def challenge(currency: str = CURRENCY) -> Challenge:
    return Challenge(
        id="auto-swap",
        method="tempo",
        intent="charge",
        request={"amount": str(AMOUNT), "currency": currency, "recipient": RECIPIENT},
    )


async def sign(
    auto_swap: bool | AutoSwap,
    balances: dict[str, int | Callable[[], int]],
    quotes: dict[str, int | Exception | Callable[[int], int]],
    *,
    chain_id: int = CHAIN_ID,
    currency: str = CURRENCY,
    gas_estimates: list[list[dict[str, str]]] | None = None,
    batch_gas: int | Callable[[list[dict[str, str]]], int] = 200_000,
    signed_fields: list[Any] | None = None,
    user_token: str | Exception | None = None,
    key_limits: Mapping[str, int | Exception] | None = None,
    key_error: Exception | None = None,
    gas_price: int = GAS_PRICE,
    **method_options: Any,
) -> tuple[list[tuple[str, int, str]], str]:
    """Sign a charge and return its calls as (to, value, data) and its fee token."""
    method = _tempo_method(
        account=ACCOUNT,
        chain_id=chain_id,
        rpc_url="https://rpc.test",
        auto_swap=auto_swap,
        **method_options,
    )
    lowered = {token.lower(): value for token, value in balances.items()}
    quoted_amounts: list[int] = []

    async def fake_rpc_call(_url: str, name: str, params: list[Any], **_: Any) -> str:
        if name == "eth_call" and params[0]["to"].lower() == FEE_MANAGER.lower():
            assert params[0]["data"].startswith("0xed498fa8")  # userTokens(address)
            if isinstance(user_token, Exception):
                raise user_token
            return "0x" + (user_token or "0x").removeprefix("0x").lower().zfill(64)
        if name == "eth_call" and params[0]["to"].lower() == ACCOUNT_KEYCHAIN.lower():
            data = params[0]["data"]
            if data.startswith("0xbc298553"):  # getKey: enforceLimits is the fourth word
                if key_error is not None:
                    raise key_error
                return "0x" + "".join(
                    f"{int(i == 3 and key_limits is not None):064x}" for i in range(5)
                )
            assert data.startswith("0x63b4290d")  # getRemainingLimit
            limits = {t.lower(): v for t, v in (key_limits or {}).items()}
            limit = limits.get("0x" + data[-40:], 0)
            if isinstance(limit, Exception):
                raise limit
            return hex(limit)
        if name == "eth_call":
            assert params[0]["to"] == STABLECOIN_DEX
            data = params[0]["data"]
            assert data.startswith("0x1576fa0e")
            token_in = "0x" + data[10 + 24 : 10 + 64]
            quoted_amounts.append(int(data[10 + 128 :], 16))
            quote = {t.lower(): q for t, q in quotes.items()}[token_in]
            if isinstance(quote, Exception):
                raise quote
            if callable(quote):
                quote = quote(quoted_amounts[-1])
            return hex(quote)
        if name == "eth_estimateGas":
            if gas_estimates is not None:
                gas_estimates.append(params[0]["calls"])
            return hex(batch_gas(params[0]["calls"]) if callable(batch_gas) else batch_gas)
        return {"eth_chainId": hex(chain_id), "eth_gasPrice": hex(gas_price)}[name]

    async def fake_balance(_url: str, token: str, address: str) -> int:
        assert address == method_options.get("root_account", ACCOUNT.address)
        balance = lowered.get(token.lower(), 0)
        return balance() if callable(balance) else balance

    with (
        patch("mpp.methods.tempo.client._rpc_call", side_effect=fake_rpc_call),
        patch("mpp.methods.tempo.client._tip20_balance", side_effect=fake_balance),
        patch("mpp.methods.tempo.client.estimate_gas", new=AsyncMock(return_value=100_000)),
    ):
        credential = await method.create_credential(challenge(currency))
    # The first quote asks for the payer's shortfall in the charge currency.
    held = lowered.get(currency.lower(), 0)
    if not callable(held):
        assert quoted_amounts[:1] in ([], [AMOUNT - held])
    fields = rlp.decode(bytes.fromhex(credential.payload["signature"][2:])[1:])
    if signed_fields is not None:
        signed_fields.extend(fields)
    calls = [
        ("0x" + to.hex(), int.from_bytes(value, "big"), "0x" + data.hex())
        for to, value, data in fields[4]
    ]
    return calls, "0x" + fields[10].hex()


def word(data: str, index: int) -> int:
    return int(data[10 + 64 * index : 10 + 64 * (index + 1)], 16)


@pytest.mark.asyncio
async def test_swaps_from_fallback_currency_with_slippage() -> None:
    calls, fee_token = await sign(True, {PATH_USD: 2_000_000}, {PATH_USD: 1_000_500})

    (approve_to, _, approve), (swap_to, _, swap), (transfer_to, _, _) = calls
    max_amount_in = 1_000_500 + 1_000_500 * 100 // 10_000
    assert approve_to == PATH_USD.lower()
    assert approve.startswith("0x095ea7b3")
    assert word(approve, 0) == int(STABLECOIN_DEX, 16) and word(approve, 1) == max_amount_in
    assert swap_to == STABLECOIN_DEX
    assert swap.startswith("0xf0122b75")
    assert [word(swap, i) for i in range(4)] == [
        int(PATH_USD, 16),
        int(CURRENCY, 16),
        AMOUNT,
        max_amount_in,
    ]
    assert transfer_to == CURRENCY
    # Fees are paid in a funded fee token, not the currency the payer lacks.
    assert fee_token == PATH_USD.lower()
    request = ChargeRequest(amount=str(AMOUNT), currency=CURRENCY, recipient=RECIPIENT)
    normalized = [(to, value, data.removeprefix("0x")) for to, value, data in calls]
    assert len(_validate_normalized_calls(normalized, request)) == 1


@pytest.mark.asyncio
async def test_no_swap_when_currency_is_funded() -> None:
    calls, fee_token = await sign(True, {CURRENCY: AMOUNT, PATH_USD: 2_000_000}, {})

    assert [to for to, _, _ in calls] == [CURRENCY]
    # As mppx, a currency outside the default fee tokens leaves the fee token to the chain.
    assert fee_token == "0x"


@pytest.mark.asyncio
async def test_options_try_explicit_currencies_first_then_defaults() -> None:
    options = AutoSwap(token_in=[PATH_USD], slippage=0.5)
    # pathUSD cannot cover its quote, OUSD's quote fails, so USDC.e funds the swap.
    calls, _ = await sign(
        options,
        {OUSD: 5_000_000, PATH_USD: 999_999, USDC: 2_000_000},
        {OUSD: RuntimeError("no route"), PATH_USD: 1_000_000, USDC: 1_000_000},
    )

    assert calls[0][0] == USDC.lower()
    assert word(calls[1][2], 3) == 1_000_000 + 1_000_000 * 50 // 10_000
    assert options.currencies() == (PATH_USD, OUSD, USDC)


@pytest.mark.asyncio
async def test_raises_when_no_currency_can_fund_the_swap() -> None:
    with pytest.raises(InsufficientFundsError, match=CURRENCY):
        await sign(True, {CURRENCY: AMOUNT - 1}, {})


@pytest.mark.asyncio
async def test_disabled_by_default() -> None:
    calls, _ = await sign(False, {}, {})

    assert [to for to, _, _ in calls] == [CURRENCY]


def test_explicit_currencies_are_deduplicated_against_defaults() -> None:
    assert AutoSwap(token_in=[USDC.upper().replace("0X", "0x")]).currencies() == (
        USDC.upper().replace("0X", "0x"),
        OUSD,
        PATH_USD,
    )


@pytest.mark.parametrize("slippage", [-1, float("nan"), float("inf")])
def test_invalid_slippage_is_rejected(slippage: float) -> None:
    with pytest.raises(ValueError, match="slippage"):
        AutoSwap(slippage=slippage)


@pytest.mark.asyncio
async def test_swaps_only_the_missing_amount() -> None:
    calls, _ = await sign(True, {CURRENCY: AMOUNT - 1, PATH_USD: 2_000_000}, {PATH_USD: 1})

    (_, _, approve), (_, _, swap), (_, _, transfer) = calls
    assert word(swap, 2) == 1
    assert word(approve, 1) == word(swap, 3) == 1
    assert word(transfer, 1) == AMOUNT


@pytest.mark.asyncio
async def test_balance_must_cover_the_slippage_adjusted_input() -> None:
    # pathUSD covers the quote but not the 1% slippage maximum, so USDC.e funds the swap.
    calls, _ = await sign(
        True,
        {PATH_USD: 1_000_000, USDC: 1_010_000},
        {PATH_USD: 1_000_000, USDC: 1_000_000},
    )

    assert calls[0][0] == USDC.lower()
    assert word(calls[0][2], 1) == word(calls[1][2], 3) == 1_010_000


@pytest.mark.asyncio
async def test_gas_limit_is_estimated_for_the_whole_swap_batch() -> None:
    estimates: list[list[dict[str, str]]] = []
    fields: list[Any] = []
    calls, _ = await sign(
        True,
        {PATH_USD: 2_000_000},
        {PATH_USD: 1_000_000},
        gas_estimates=estimates,
        batch_gas=1_500_000,
        signed_fields=fields,
    )

    # One estimate covers approve, swap and transfer, so the limit exceeds the default.
    assert [[call["to"] for call in batch] for batch in estimates] == [[to for to, _, _ in calls]]
    # The signed gas limit (field 3) is the batch estimate plus headroom.
    assert int.from_bytes(fields[3], "big") == 1_505_000


@pytest.mark.asyncio
async def test_fee_token_excludes_the_balance_the_swap_spends() -> None:
    # pathUSD covers the swap's slippage maximum exactly, so the fee comes from USDC.e.
    max_amount_in = 1_010_000
    calls, fee_token = await sign(True, {PATH_USD: max_amount_in, USDC: FEE}, {PATH_USD: 1_000_000})

    assert calls[0][0] == PATH_USD.lower()
    assert fee_token == USDC.lower()

    with pytest.raises(TransactionError, match="transaction fees"):
        await sign(True, {PATH_USD: max_amount_in + FEE - 1}, {PATH_USD: 1_000_000})


@pytest.mark.asyncio
async def test_fee_token_excludes_held_currency_the_payment_spends() -> None:
    # Half the pathUSD charge is held and committed to the transfer: USDC.e pays the fee.
    held = AMOUNT // 2
    calls, fee_token = await sign(
        True, {PATH_USD: held, USDC: 2_000_000}, {USDC: held}, currency=PATH_USD
    )

    assert calls[0][0] == USDC.lower()
    assert word(calls[1][2], 2) == AMOUNT - held
    assert fee_token == USDC.lower()


@pytest.mark.asyncio
async def test_buys_the_fee_when_the_held_currency_is_the_only_fee_token() -> None:
    # On Moderato only pathUSD pays fees, so the swap also buys the fee it takes.
    held = AMOUNT // 2
    calls, fee_token = await sign(
        True,
        {PATH_USD: held, USDC: 2_000_000},
        {USDC: held + FEE},
        chain_id=TESTNET_CHAIN_ID,
        currency=PATH_USD,
    )

    assert calls[0][0] == USDC.lower()
    assert word(calls[1][2], 2) == AMOUNT - held + FEE
    assert fee_token == PATH_USD.lower()


@pytest.mark.asyncio
async def test_fee_headroom_swap_never_buys_more_than_the_charge() -> None:
    # pathUSD covers the payment's swap but not the swap that also buys the fee, so the
    # fee rebuild moves to a token that cannot pay fees. That frees pathUSD to pay the fee,
    # so the swap buys only the charge: the server rejects a swap output above the payment.
    def one_to_one(amount: int) -> int:
        return amount

    calls, fee_token = await sign(
        AutoSwap(token_in=[PATH_USD, NON_FEE_TOKEN]),
        {PATH_USD: 1_010_000 + FEE // 2, NON_FEE_TOKEN: 2_000_000},
        {PATH_USD: one_to_one, NON_FEE_TOKEN: one_to_one},
        currency=USDC,
    )

    assert calls[0][0] == NON_FEE_TOKEN.lower()
    assert word(calls[1][2], 2) == AMOUNT
    assert fee_token == PATH_USD.lower()
    request = ChargeRequest(amount=str(AMOUNT), currency=USDC, recipient=RECIPIENT)
    normalized = [(to, value, data.removeprefix("0x")) for to, value, data in calls]
    assert len(_validate_normalized_calls(normalized, request)) == 1


@pytest.mark.asyncio
async def test_fee_headroom_rebuild_re_estimates_gas_for_the_new_route() -> None:
    # The first batch swaps from pathUSD; the fee rebuild moves to another token, whose route costs
    # more gas. The signed limit covers the batch that is signed, not the first one.
    def one_to_one(amount: int) -> int:
        return amount

    def route_gas(batch: list[dict[str, str]]) -> int:
        return 1_500_000 if batch[0]["to"] == NON_FEE_TOKEN.lower() else 200_000

    estimates: list[list[dict[str, str]]] = []
    fields: list[Any] = []
    calls, fee_token = await sign(
        AutoSwap(token_in=[PATH_USD, NON_FEE_TOKEN]),
        {PATH_USD: 1_010_000 + FEE // 2, NON_FEE_TOKEN: 2_000_000},
        {PATH_USD: one_to_one, NON_FEE_TOKEN: one_to_one},
        currency=USDC,
        gas_estimates=estimates,
        batch_gas=route_gas,
        signed_fields=fields,
    )

    assert calls[0][0] == NON_FEE_TOKEN.lower()
    assert fee_token == PATH_USD.lower()
    assert estimates[-1][0]["to"] == NON_FEE_TOKEN.lower()
    assert int.from_bytes(fields[3], "big") == 1_505_000


@pytest.mark.asyncio
async def test_fee_headroom_rebuild_sends_a_plain_transfer_when_no_swap_is_needed() -> None:
    # The payer's USDC.e balance rises between the first read and the fee rebuild, so the
    # rebuild needs no swap: the charge is a plain transfer instead of an IndexError.
    reads = iter([0, 0])

    def usdc() -> int:
        return next(reads, AMOUNT + 10 * FEE)

    calls, _ = await sign(
        AutoSwap(token_in=[PATH_USD]),
        {USDC: usdc, PATH_USD: 1_010_000 + FEE // 2},
        {PATH_USD: 1_000_000},
        currency=USDC,
    )

    assert [to for to, _, _ in calls] == [USDC.lower()]


@pytest.mark.asyncio
async def test_fee_headroom_swap_fails_locally_when_the_held_currency_cannot_pay_the_fee() -> None:
    # The payer holds less pathUSD than the fee when the fee swap is built, so buying the
    # fee would make the swap output exceed the charge. The client fails before signing,
    # even when a later balance read sees enough pathUSD for the fee.
    reads = iter([FEE // 2, FEE // 2, FEE // 2])

    def path_usd() -> int:
        return next(reads, 2 * FEE)

    def one_to_one(amount: int) -> int:
        return amount

    with pytest.raises(TransactionError, match="transaction fees"):
        await sign(
            True,
            {PATH_USD: path_usd, USDC: 2_000_000},
            {USDC: one_to_one},
            chain_id=TESTNET_CHAIN_ID,
            currency=PATH_USD,
        )


@pytest.mark.asyncio
async def test_expected_recipients_only_swap_into_currencies_the_client_chose() -> None:
    # The recipient is allowed, but the challenge names a token the client never chose:
    # buying it would hand the payer's pathUSD to whoever sells that token on the DEX.
    with pytest.raises(TransactionError, match="expected_recipients"):
        await sign(True, {PATH_USD: 2_000_000}, {PATH_USD: AMOUNT}, expected_recipients=[RECIPIENT])

    # A pinned currency, or one the client swaps from, is still bought.
    calls, _ = await sign(
        True,
        {PATH_USD: 2_000_000},
        {PATH_USD: AMOUNT},
        currencies=[CURRENCY],
        expected_recipients=[RECIPIENT],
    )
    assert calls[1][0] == STABLECOIN_DEX
    calls, _ = await sign(
        True,
        {PATH_USD: 2_000_000},
        {PATH_USD: AMOUNT},
        currency=USDC,
        expected_recipients=[RECIPIENT],
    )
    assert calls[1][0] == STABLECOIN_DEX


@pytest.mark.asyncio
async def test_explicit_fee_token_swap_input_keeps_the_fee() -> None:
    # pathUSD covers the swap's slippage maximum and the fee, so it funds both.
    calls, fee_token = await sign(
        AutoSwap(token_in=[PATH_USD]),
        {PATH_USD: 1_010_000 + FEE, USDC: 2_000_000},
        {PATH_USD: 1_000_000, USDC: 1_000_000},
        payer_fee_token=PATH_USD,
    )

    assert calls[0][0] == PATH_USD.lower()
    assert fee_token == PATH_USD.lower()


@pytest.mark.asyncio
async def test_explicit_fee_token_swap_input_without_the_fee_swaps_from_another_currency() -> None:
    # Swapping from pathUSD would leave less than the fee in it: USDC.e funds the swap.
    calls, fee_token = await sign(
        True,
        {PATH_USD: 1_010_000 + FEE - 1, USDC: 2_000_000},
        {PATH_USD: 1_000_000, USDC: 1_000_000},
        payer_fee_token=PATH_USD,
    )

    assert calls[0][0] == USDC.lower()
    assert fee_token == PATH_USD.lower()

    # No other currency can fund the swap, so the client fails before signing.
    with pytest.raises(TransactionError, match="transaction fees"):
        await sign(
            True,
            {PATH_USD: 1_010_000 + FEE - 1},
            {PATH_USD: 1_000_000},
            payer_fee_token=PATH_USD,
        )


@pytest.mark.asyncio
async def test_explicit_fee_token_swap_output_buys_the_fee() -> None:
    # The fee token is the charge currency the payment spends, so the swap also buys the fee.
    held = AMOUNT // 2

    def one_to_one(amount: int) -> int:
        return amount

    calls, fee_token = await sign(
        True,
        {USDC: held, PATH_USD: 2_000_000},
        {PATH_USD: one_to_one},
        currency=USDC,
        payer_fee_token=USDC,
    )

    assert calls[0][0] == PATH_USD.lower()
    assert word(calls[1][2], 2) == AMOUNT - held + FEE
    assert fee_token == USDC.lower()


def test_default_currencies_try_ousd_then_usdc_then_path_usd() -> None:
    assert AutoSwap().currencies() == (OUSD, USDC, PATH_USD)


def test_fallback_false_swaps_only_from_token_in() -> None:
    assert AutoSwap(token_in=[OUSD], fallback=False).currencies() == (OUSD,)
    assert AutoSwap(token_in=[], fallback=False).currencies() == ()
    # Without token_in, fallback is ignored and the defaults apply.
    assert AutoSwap(fallback=False).currencies() == (OUSD, USDC, PATH_USD)


@pytest.mark.asyncio
async def test_fallback_false_never_swaps_from_a_default_currency() -> None:
    # OUSD has no route; pathUSD could fund the swap but is not in the allowlist.
    with pytest.raises(InsufficientFundsError):
        await sign(
            AutoSwap(token_in=[OUSD], fallback=False),
            {OUSD: 5_000_000, PATH_USD: 5_000_000},
            {OUSD: RuntimeError("no route"), PATH_USD: AMOUNT},
        )


@pytest.mark.asyncio
async def test_swaps_from_ousd_and_pays_the_fee_in_ousd() -> None:
    # The payer holds OUSD and pathUSD: OUSD comes first for both the swap and the fee.
    calls, fee_token = await sign(
        True, {OUSD: 2_000_000, PATH_USD: 2_000_000}, {OUSD: AMOUNT}, currency=USDC
    )

    assert calls[0][0] == OUSD.lower()
    assert [word(calls[1][2], i) for i in range(3)] == [int(OUSD, 16), int(USDC, 16), AMOUNT]
    assert fee_token == OUSD.lower()


@pytest.mark.asyncio
async def test_payer_holding_only_ousd_pays_an_unsponsored_fee_in_ousd() -> None:
    # OUSD funds the swap and the fee; the swap buys only the charge.
    calls, fee_token = await sign(
        True, {OUSD: 5_000_000}, {OUSD: lambda amount: amount}, currency=USDC
    )

    assert calls[0][0] == OUSD.lower()
    assert word(calls[1][2], 2) == AMOUNT
    assert fee_token == OUSD.lower()


@pytest.mark.asyncio
@pytest.mark.parametrize("auto_swap", [False, True])
async def test_ousd_charge_pays_the_fee_in_another_token_when_ousd_covers_only_the_charge(
    auto_swap: bool,
) -> None:
    # As mppx's payerFeeToken: OUSD covers the payment but not the payment plus the
    # default gas budget, so gas comes from the first other fee token covering it.
    calls, fee_token = await sign(
        auto_swap, {OUSD: AMOUNT, USDC: 1, PATH_USD: DEFAULT_FEE_BUDGET}, {}, currency=OUSD
    )

    assert [to for to, _, _ in calls] == [OUSD.lower()]
    assert fee_token == PATH_USD.lower()


@pytest.mark.asyncio
async def test_ousd_charge_pays_the_fee_in_ousd_when_it_covers_the_charge_and_the_fee() -> None:
    calls, fee_token = await sign(
        False, {OUSD: AMOUNT + DEFAULT_FEE_BUDGET, PATH_USD: 2_000_000}, {}, currency=OUSD
    )

    assert [to for to, _, _ in calls] == [OUSD.lower()]
    assert fee_token == OUSD.lower()


@pytest.mark.asyncio
async def test_ousd_charge_keeps_ousd_when_its_balance_is_unread() -> None:
    def unread() -> int:
        raise RuntimeError("balance unavailable")

    _, fee_token = await sign(False, {OUSD: unread, USDC: 2_000_000}, {}, currency=OUSD)

    assert fee_token == OUSD.lower()


@pytest.mark.asyncio
async def test_ousd_charge_keeps_ousd_when_no_other_token_covers_the_fee() -> None:
    _, fee_token = await sign(
        False, {OUSD: AMOUNT, PATH_USD: DEFAULT_FEE_BUDGET - 1}, {}, currency=OUSD
    )

    assert fee_token == OUSD.lower()


@pytest.mark.asyncio
async def test_charge_pays_the_fee_in_the_payers_preferred_token() -> None:
    _, fee_token = await sign(False, {OUSD: 2_000_000}, {}, currency=OUSD, user_token=PATH_USD)

    assert fee_token == PATH_USD.lower()


@pytest.mark.asyncio
async def test_unreadable_preference_leaves_the_fee_token_to_the_chain() -> None:
    _, fee_token = await sign(
        False, {OUSD: 2_000_000}, {}, currency=OUSD, user_token=RuntimeError("rpc failure")
    )

    assert fee_token == "0x"


@pytest.mark.asyncio
async def test_access_key_charge_pays_the_fee_in_the_charge_currency() -> None:
    # An access key's spending limits may not cover the root's fee-token
    # preference, so it pays in the currency its limits are set for when
    # that covers the amount plus gas.
    calls, fee_token = await sign(
        False,
        {OUSD: AMOUNT + DEFAULT_FEE_BUDGET, PATH_USD: 2_000_000},
        {},
        currency=OUSD,
        root_account=ROOT,
        user_token=USDC,
    )

    assert [to for to, _, _ in calls] == [OUSD.lower()]
    assert fee_token == OUSD.lower()


@pytest.mark.asyncio
async def test_access_key_charge_pays_the_fee_in_the_currency_its_limits_cover() -> None:
    # A key's spending limits may cover only the charge currency, even when it
    # cannot also cover gas.
    calls, fee_token = await sign(
        False,
        {OUSD: AMOUNT, PATH_USD: 2_000_000},
        {},
        currency=OUSD,
        root_account=ROOT,
        user_token=PATH_USD,
        key_limits={OUSD: 10_000_000},
    )

    assert [to for to, _, _ in calls] == [OUSD.lower()]
    assert fee_token == OUSD.lower()


@pytest.mark.asyncio
@pytest.mark.parametrize("key_limits", [None, {OUSD: 10_000_000, PATH_USD: 10_000_000}])
async def test_access_key_charge_pays_the_fee_in_path_usd_when_ousd_covers_only_the_amount(
    key_limits: dict[str, int] | None,
) -> None:
    # Without limits, or with a pathUSD limit that covers gas, the key pays gas
    # in funded pathUSD rather than in an OUSD balance that cannot cover both.
    calls, fee_token = await sign(
        False,
        {OUSD: AMOUNT, PATH_USD: 2_000_000},
        {},
        currency=OUSD,
        root_account=ROOT,
        key_limits=key_limits,
    )

    assert [to for to, _, _ in calls] == [OUSD.lower()]
    assert fee_token == PATH_USD.lower()


@pytest.mark.asyncio
async def test_access_key_pays_gas_in_path_usd_when_its_ousd_limit_covers_only_the_amount() -> None:
    # The root's OUSD covers the amount plus gas, but the key's OUSD limit
    # covers only the amount, so gas comes from pathUSD, which its limit covers.
    calls, fee_token = await sign(
        False,
        {OUSD: AMOUNT + DEFAULT_FEE_BUDGET, PATH_USD: 2_000_000},
        {},
        currency=OUSD,
        root_account=ROOT,
        key_limits={OUSD: AMOUNT, PATH_USD: 10_000_000},
    )

    assert [to for to, _, _ in calls] == [OUSD.lower()]
    assert fee_token == PATH_USD.lower()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("ousd", "expected"),
    [(AMOUNT, PATH_USD), (AMOUNT + 1_000, PATH_USD), (AMOUNT + DEFAULT_FEE_BUDGET, OUSD)],
)
async def test_access_key_pays_gas_in_a_token_that_may_cover_it_when_its_key_cannot_be_read(
    ousd: int, expected: str
) -> None:
    # An unread key rules no token out, so the key pays gas in OUSD when it
    # covers the amount plus gas, else in funded pathUSD, never in a known-short OUSD.
    calls, fee_token = await sign(
        False,
        {OUSD: ousd, PATH_USD: 2_000_000},
        {},
        currency=OUSD,
        root_account=ROOT,
        key_error=RuntimeError("rpc failure"),
    )

    assert [to for to, _, _ in calls] == [OUSD.lower()]
    assert fee_token == expected.lower()


@pytest.mark.asyncio
async def test_access_key_pays_gas_in_path_usd_when_its_limit_cannot_be_read() -> None:
    # OUSD cannot cover gas, and pathUSD's unread limit may, so pathUSD pays gas.
    calls, fee_token = await sign(
        False,
        {OUSD: AMOUNT, PATH_USD: 2_000_000},
        {},
        currency=OUSD,
        root_account=ROOT,
        key_limits={OUSD: 10_000_000, PATH_USD: RuntimeError("rpc failure")},
    )

    assert [to for to, _, _ in calls] == [OUSD.lower()]
    assert fee_token == PATH_USD.lower()


@pytest.mark.asyncio
async def test_access_key_pays_gas_in_path_usd_when_its_ousd_balance_cannot_be_read() -> None:
    # The OUSD balance is unknown, but the key's OUSD limit covers only the
    # amount, so gas comes from funded pathUSD.
    def unreadable() -> int:
        raise RuntimeError("rpc failure")

    calls, fee_token = await sign(
        False,
        {OUSD: unreadable, PATH_USD: 2_000_000},
        {},
        currency=OUSD,
        root_account=ROOT,
        key_limits={OUSD: AMOUNT, PATH_USD: 10_000_000},
    )

    assert [to for to, _, _ in calls] == [OUSD.lower()]
    assert fee_token == PATH_USD.lower()


@pytest.mark.asyncio
async def test_access_key_charge_in_another_currency_leaves_the_fee_token_to_the_chain() -> None:
    calls, fee_token = await sign(
        False,
        {NON_FEE_TOKEN: AMOUNT, PATH_USD: 2_000_000},
        {},
        currency=NON_FEE_TOKEN,
        root_account=ROOT,
    )

    assert [to for to, _, _ in calls] == [NON_FEE_TOKEN.lower()]
    assert fee_token == "0x"


@pytest.mark.asyncio
async def test_access_key_swaps_from_a_currency_its_limits_cover() -> None:
    # The root account holds OUSD, but the key may only spend pathUSD.
    calls, fee_token = await sign(
        True,
        {OUSD: 5_000_000, PATH_USD: 5_000_000},
        {OUSD: AMOUNT, PATH_USD: AMOUNT},
        currency=USDC,
        root_account=ROOT,
        key_limits={PATH_USD: 10_000_000},
    )

    assert calls[0][0] == PATH_USD.lower()
    # Gas is not paid in OUSD either, which the key's limits do not cover.
    assert fee_token == PATH_USD.lower()


@pytest.mark.asyncio
async def test_access_key_without_limits_swaps_from_ousd_first() -> None:
    calls, _ = await sign(
        True,
        {OUSD: 5_000_000, PATH_USD: 5_000_000},
        {OUSD: AMOUNT, PATH_USD: AMOUNT},
        currency=USDC,
        root_account=ROOT,
    )

    assert calls[0][0] == OUSD.lower()


@pytest.mark.asyncio
async def test_access_key_whose_limits_cover_no_swap_keeps_the_balance_order() -> None:
    calls, _ = await sign(
        True,
        {OUSD: 5_000_000, PATH_USD: 5_000_000},
        {OUSD: AMOUNT, PATH_USD: AMOUNT},
        currency=USDC,
        root_account=ROOT,
        key_limits={},
    )

    assert calls[0][0] == OUSD.lower()


@pytest.mark.asyncio
async def test_access_key_limits_that_cannot_be_read_are_ignored() -> None:
    method = _tempo_method(
        account=ACCOUNT, root_account=ROOT, chain_id=CHAIN_ID, rpc_url="https://rpc.test"
    )

    async def unreadable_key(_url: str, _name: str, _params: list[Any], **_: Any) -> str:
        raise RuntimeError("rpc failure")

    with patch("mpp.methods.tempo.client._rpc_call", side_effect=unreadable_key):
        assert await method._access_key_limits("https://rpc.test", [OUSD]) is None

    async def unreadable_limit(_url: str, _name: str, params: list[Any], **_: Any) -> str:
        if params[0]["data"].startswith("0xbc298553"):
            return "0x" + "".join(f"{int(i == 3):064x}" for i in range(5))
        if params[0]["data"].endswith(OUSD[2:].lower()):
            raise RuntimeError("rpc failure")
        return hex(7)

    with patch("mpp.methods.tempo.client._rpc_call", side_effect=unreadable_limit):
        limits = await method._access_key_limits("https://rpc.test", [OUSD, PATH_USD])
    assert limits == {PATH_USD.lower(): 7}

    plain = _tempo_method(account=ACCOUNT, chain_id=CHAIN_ID, rpc_url="https://rpc.test")
    assert await plain._access_key_limits("https://rpc.test", [OUSD]) is None


@pytest.mark.asyncio
async def test_mach_swap_keeps_the_swapped_balance_out_of_the_fee_token() -> None:
    # The swap into MACH spends most of the OUSD: what is left cannot pay gas.
    calls, fee_token = await sign(
        True,
        {OUSD: AMOUNT + 500, PATH_USD: DEFAULT_FEE_BUDGET},
        {OUSD: AMOUNT - AMOUNT // 101},
        currency=MACH,
    )

    assert calls[0][0] == OUSD.lower()
    assert fee_token == PATH_USD.lower()


@pytest.mark.asyncio
async def test_mach_charge_sizes_the_fee_token_for_the_prepared_gas() -> None:
    # The batch's gas costs more than the default budget: OUSD covers the
    # budget but not the gas, pathUSD covers both.
    _, fee_token = await sign(
        False,
        {MACH: 2_000_000, OUSD: DEFAULT_FEE_BUDGET, PATH_USD: 10 * DEFAULT_FEE_BUDGET},
        {},
        currency=MACH,
        gas_price=10**11,
    )

    assert fee_token == PATH_USD.lower()


@pytest.mark.asyncio
async def test_access_key_mach_charge_pays_the_fee_in_path_usd_before_ousd() -> None:
    # As mppx's accessKeyFeeTokens: OUSD is never tried for an access key.
    _, fee_token = await sign(
        False,
        {MACH: 2_000_000, OUSD: 2_000_000, PATH_USD: DEFAULT_FEE_BUDGET},
        {},
        currency=MACH,
        root_account=ROOT,
    )

    assert fee_token == PATH_USD.lower()


@pytest.mark.asyncio
async def test_mach_charge_pays_the_fee_in_ousd_first() -> None:
    _, fee_token = await sign(
        False,
        {MACH: 2_000_000, OUSD: DEFAULT_FEE_BUDGET, PATH_USD: DEFAULT_FEE_BUDGET},
        {},
        currency=MACH,
    )

    assert fee_token == OUSD.lower()
