"""Fee-token selection (mppx's tempo/internal/fee-token.ts tests)."""

from __future__ import annotations

import pytest

from mpp.methods.tempo import CHAIN_ID, OUSD, PATH_USD, TESTNET_CHAIN_ID, USDC
from mpp.methods.tempo._defaults import MACH
from mpp.methods.tempo._fee_payer import (
    SPONSORED_SIMULATION_GAS_BUFFER,
    sponsored_preflight_gas,
)
from mpp.methods.tempo._fee_token import (
    DEFAULT_FEE_BUDGET,
    access_key_fee_tokens,
    decode_user_token,
    default_fee_tokens,
    fee_budget,
    payer_fee_token,
    resolve_fee_token,
    settlement_fee_tokens,
)
from mpp.methods.tempo.fee_payer_policy import get_policy


def balances(values: dict[str, int | Exception]):
    lowered = {token.lower(): value for token, value in values.items()}

    async def balance_of(token: str) -> int:
        value = lowered.get(token.lower(), 0)
        if isinstance(value, Exception):
            raise value
        return value

    return balance_of


def no_preference(token: str | None = None):
    async def user_token() -> str | None:
        return token

    return user_token


async def unreadable_preference() -> str | None:
    raise RuntimeError("unreadable")


class TestFeeBudget:
    def test_converts_gas_times_max_fee_per_gas_to_stablecoin_base_units_rounding_up(self) -> None:
        assert fee_budget(21_000, 20_000_000_000) == 420
        assert fee_budget(21_001, 20_000_000_000) == 421
        assert fee_budget(1, 1) == 1
        assert fee_budget(None, 1) is None
        assert fee_budget(1, 0) is None


class TestDefaults:
    def test_orders_ousd_the_chain_default_currency_then_path_usd(self) -> None:
        assert default_fee_tokens(CHAIN_ID) == (OUSD, USDC, PATH_USD)
        assert default_fee_tokens(TESTNET_CHAIN_ID) == (OUSD, PATH_USD)
        assert default_fee_tokens(31337) == (OUSD, PATH_USD)

    def test_settlements_of_machine_token_channels_pay_in_the_default_fee_tokens(self) -> None:
        for chain_id in (CHAIN_ID, TESTNET_CHAIN_ID):
            assert settlement_fee_tokens(chain_id, MACH) == default_fee_tokens(chain_id)
            assert settlement_fee_tokens(chain_id, MACH.lower()) == default_fee_tokens(chain_id)
            for token in (OUSD, USDC, PATH_USD):
                assert settlement_fee_tokens(chain_id, token) == (token,)
        # A chain without a deployment has no machine token.
        assert settlement_fee_tokens(31337, MACH) == (MACH,)
        assert settlement_fee_tokens(None, MACH) == (MACH,)

    def test_access_key_fee_tokens_leave_ousd_out_and_keep_path_usd_first(self) -> None:
        assert access_key_fee_tokens(CHAIN_ID) == (PATH_USD, USDC)
        assert access_key_fee_tokens(TESTNET_CHAIN_ID) == (PATH_USD,)

    def test_decodes_the_user_token(self) -> None:
        assert decode_user_token("0x" + "0" * 64) is None
        assert decode_user_token("0x" + USDC[2:].lower().zfill(64)) == USDC.lower()
        with pytest.raises(ValueError):
            decode_user_token("0x")
        with pytest.raises(ValueError):
            decode_user_token("0x" + "f" * 64)


@pytest.mark.asyncio
class TestResolveFeeToken:
    async def test_skips_a_dust_ousd_balance_for_a_token_that_covers_the_gas_budget(self) -> None:
        tokens = default_fee_tokens(CHAIN_ID)
        balance_of = balances({OUSD: 1, USDC: DEFAULT_FEE_BUDGET})
        assert await resolve_fee_token(tokens, balance_of, DEFAULT_FEE_BUDGET) == USDC

    async def test_picks_ousd_first_when_it_covers_the_gas_budget(self) -> None:
        tokens = default_fee_tokens(CHAIN_ID)
        balance_of = balances({OUSD: DEFAULT_FEE_BUDGET, PATH_USD: DEFAULT_FEE_BUDGET})
        assert await resolve_fee_token(tokens, balance_of, DEFAULT_FEE_BUDGET) == OUSD

    async def test_falls_back_to_the_first_funded_token_when_none_covers_the_gas_budget(
        self,
    ) -> None:
        tokens = default_fee_tokens(CHAIN_ID)
        balance_of = balances({USDC: 1, PATH_USD: 2})
        assert await resolve_fee_token(tokens, balance_of, DEFAULT_FEE_BUDGET) == USDC

    async def test_falls_back_to_path_usd_rather_than_ousd_when_balances_cannot_be_read(
        self,
    ) -> None:
        tokens = default_fee_tokens(CHAIN_ID)
        error = RuntimeError("unreadable")
        balance_of = balances({OUSD: error, USDC: error, PATH_USD: error})
        assert await resolve_fee_token(tokens, balance_of, DEFAULT_FEE_BUDGET) == PATH_USD

    async def test_prefers_an_unread_path_usd_fallback_over_ousd_dust_below_the_gas_budget(
        self,
    ) -> None:
        tokens = default_fee_tokens(CHAIN_ID)
        balance_of = balances({OUSD: 1, PATH_USD: RuntimeError("unreadable")})
        assert await resolve_fee_token(tokens, balance_of, DEFAULT_FEE_BUDGET) == PATH_USD

    async def test_prefers_an_unread_token_over_a_short_one_when_the_path_usd_fallback_reads_zero(
        self,
    ) -> None:
        tokens = default_fee_tokens(CHAIN_ID)
        balance_of = balances({OUSD: 1, USDC: RuntimeError("unreadable"), PATH_USD: 0})
        assert await resolve_fee_token(tokens, balance_of, DEFAULT_FEE_BUDGET) == USDC

    async def test_prefers_an_unread_token_over_short_ousd_and_path_usd_balances(
        self,
    ) -> None:
        tokens = default_fee_tokens(CHAIN_ID)
        balance_of = balances({OUSD: 2, USDC: RuntimeError("unreadable"), PATH_USD: 1})
        assert await resolve_fee_token(tokens, balance_of, DEFAULT_FEE_BUDGET) == USDC

    async def test_keeps_a_funded_token_over_an_unread_one_below_an_estimated_budget(
        self,
    ) -> None:
        # A fixed estimate may overstate the fee, so a held balance below it may pay.
        tokens = default_fee_tokens(CHAIN_ID)
        balance_of = balances({OUSD: 2, USDC: RuntimeError("unreadable"), PATH_USD: 1})
        assert (
            await resolve_fee_token(
                tokens, balance_of, DEFAULT_FEE_BUDGET, min_balance_is_estimate=True
            )
            == OUSD
        )

    async def test_keeps_the_largest_funded_balance_below_an_estimated_budget(self) -> None:
        tokens = default_fee_tokens(CHAIN_ID)
        balance_of = balances({OUSD: 1, USDC: RuntimeError("unreadable"), PATH_USD: 10_000})
        assert (
            await resolve_fee_token(
                tokens, balance_of, DEFAULT_FEE_BUDGET, min_balance_is_estimate=True
            )
            == PATH_USD
        )

    async def test_prefers_an_unread_path_usd_fallback_below_an_estimated_budget(self) -> None:
        tokens = default_fee_tokens(CHAIN_ID)
        balance_of = balances({OUSD: 1, USDC: 0, PATH_USD: RuntimeError("unreadable")})
        assert (
            await resolve_fee_token(
                tokens, balance_of, DEFAULT_FEE_BUDGET, min_balance_is_estimate=True
            )
            == PATH_USD
        )

    async def test_falls_back_to_path_usd_rather_than_ousd_when_no_token_is_funded(self) -> None:
        tokens = default_fee_tokens(CHAIN_ID)
        assert await resolve_fee_token(tokens, balances({}), DEFAULT_FEE_BUDGET) == PATH_USD

    async def test_skips_a_path_usd_fallback_read_as_zero_for_an_unread_token(self) -> None:
        tokens = default_fee_tokens(TESTNET_CHAIN_ID)
        balance_of = balances({OUSD: RuntimeError("unreadable"), PATH_USD: 0})
        assert await resolve_fee_token(tokens, balance_of, DEFAULT_FEE_BUDGET) == OUSD

    async def test_without_a_budget_picks_the_first_funded_token(self) -> None:
        tokens = default_fee_tokens(CHAIN_ID)
        assert await resolve_fee_token(tokens, balances({OUSD: 1})) == OUSD

    async def test_an_allowlist_not_led_by_ousd_falls_back_to_its_first_token(self) -> None:
        assert await resolve_fee_token((USDC, OUSD), balances({})) == USDC


@pytest.mark.asyncio
class TestPayerFeeToken:
    async def test_pays_gas_in_the_payment_currency_when_it_covers_the_amount_and_gas(
        self,
    ) -> None:
        token = await payer_fee_token(
            amount=1_000,
            balance_of=balances({OUSD: 1_000 + DEFAULT_FEE_BUDGET}),
            chain_id=CHAIN_ID,
            currency=OUSD,
            user_token=no_preference(),
        )
        assert token == OUSD

    async def test_pays_gas_in_the_first_supported_fee_token_that_covers_it_otherwise(
        self,
    ) -> None:
        token = await payer_fee_token(
            amount=1_000,
            balance_of=balances({OUSD: 1_000, USDC: 1, PATH_USD: DEFAULT_FEE_BUDGET}),
            chain_id=CHAIN_ID,
            currency=OUSD,
            user_token=no_preference(),
        )
        assert token == PATH_USD

    async def test_keeps_the_payment_currency_when_no_other_token_covers_gas(self) -> None:
        token = await payer_fee_token(
            amount=1_000,
            balance_of=balances({OUSD: 1_000, PATH_USD: 1}),
            chain_id=CHAIN_ID,
            currency=OUSD,
            user_token=no_preference(),
        )
        assert token == OUSD

    async def test_skips_another_token_whose_balance_cannot_be_read(self) -> None:
        token = await payer_fee_token(
            amount=1_000,
            balance_of=balances({USDC: RuntimeError("unreadable"), PATH_USD: DEFAULT_FEE_BUDGET}),
            chain_id=CHAIN_ID,
            currency=OUSD,
            user_token=no_preference(),
        )
        assert token == PATH_USD

    async def test_keeps_the_payment_currency_when_its_balance_cannot_be_read(self) -> None:
        token = await payer_fee_token(
            amount=1_000,
            balance_of=balances({OUSD: RuntimeError("unreadable"), PATH_USD: 10**9}),
            chain_id=CHAIN_ID,
            currency=OUSD,
            user_token=no_preference(),
        )
        assert token == OUSD

    async def test_uses_the_payers_preference(self) -> None:
        token = await payer_fee_token(
            amount=1_000,
            balance_of=balances({}),
            chain_id=CHAIN_ID,
            currency=OUSD,
            user_token=no_preference(USDC),
        )
        assert token == USDC

    async def test_leaves_the_choice_to_the_chain_when_the_preference_cannot_be_read(
        self,
    ) -> None:
        token = await payer_fee_token(
            amount=1_000,
            balance_of=balances({OUSD: 10**9}),
            chain_id=CHAIN_ID,
            currency=OUSD,
            user_token=unreadable_preference,
        )
        assert token is None

    async def test_leaves_the_choice_to_the_chain_for_another_currency(self) -> None:
        token = await payer_fee_token(
            amount=1_000,
            balance_of=balances({}),
            chain_id=CHAIN_ID,
            currency="0x20c0000000000000000000000000000000000001",
            user_token=no_preference(),
        )
        assert token is None


class TestSponsoredPreflightGas:
    def test_budgets_fee_token_selection_for_the_clamped_preflight_gas(self) -> None:
        policy = get_policy(CHAIN_ID)
        gas = 100_000
        max_fee_per_gas = policy.max_total_fee // (gas + SPONSORED_SIMULATION_GAS_BUFFER // 2)
        # The buffer would exceed the policy's total fee, so the preflight gas is clamped.
        preflight = sponsored_preflight_gas(gas, max_fee_per_gas, policy)
        assert gas < preflight < gas + SPONSORED_SIMULATION_GAS_BUFFER
        assert preflight * max_fee_per_gas <= policy.max_total_fee

    def test_keeps_the_unclamped_buffer_for_gas_the_policy_rejects(self) -> None:
        policy = get_policy(CHAIN_ID)
        gas = policy.max_gas + 1
        assert sponsored_preflight_gas(gas, 1, policy) == gas + SPONSORED_SIMULATION_GAS_BUFFER
