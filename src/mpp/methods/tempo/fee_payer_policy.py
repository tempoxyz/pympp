"""Fee payer policy defaults for sponsored Tempo transactions."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from mpp.methods.tempo._defaults import CHAIN_ID, TESTNET_CHAIN_ID


@dataclass(frozen=True, slots=True)
class Policy:
    max_gas: int
    max_fee_per_gas: int
    max_priority_fee_per_gas: int
    max_total_fee: int
    max_validity_window_seconds: int


# Sponsored transactions must stay valid at least this long after cosigning.
MIN_REMAINING_VALIDITY_SECONDS = 15


DEFAULT_POLICY = Policy(
    max_gas=2_000_000,
    max_fee_per_gas=100_000_000_000,
    max_priority_fee_per_gas=10_000_000_000,
    max_total_fee=50_000_000_000_000_000,
    max_validity_window_seconds=15 * 60,
)


POLICY_BY_CHAIN_ID: dict[int, Policy] = {
    CHAIN_ID: DEFAULT_POLICY,
    TESTNET_CHAIN_ID: Policy(
        max_gas=DEFAULT_POLICY.max_gas,
        max_fee_per_gas=DEFAULT_POLICY.max_fee_per_gas,
        max_priority_fee_per_gas=50_000_000_000,
        max_total_fee=DEFAULT_POLICY.max_total_fee,
        max_validity_window_seconds=DEFAULT_POLICY.max_validity_window_seconds,
    ),
}


# Installing a scoped access key writes its limits and permissions on first use, at about
# 250,000 gas per storage slot. A Tempo ID key (2 limits, 4 targets, 8 selectors, 1 recipient)
# estimates at 9,735,096 gas on mainnet.
DEFAULT_KEY_AUTHORIZATION_MAX_GAS = 15_000_000


def get_policy(
    chain_id: int,
    overrides: Mapping[str, int] | None = None,
    *,
    has_key_authorization: bool = False,
) -> Policy:
    """The sponsor policy for ``chain_id``, with ``overrides`` applied.

    A transaction that carries an inline key authorization
    (``has_key_authorization``) may use up to
    :data:`DEFAULT_KEY_AUTHORIZATION_MAX_GAS` gas by default; a ``max_gas``
    override, or a :data:`POLICY_BY_CHAIN_ID` entry with its own ``max_gas``, still
    replaces that default. As in mppx, the raised gas default keeps the base
    ``max_total_fee`` per unit of gas (0.375 USD at 15,000,000 gas) unless
    ``max_gas`` or ``max_total_fee`` is overridden, or the chain's
    :data:`POLICY_BY_CHAIN_ID` entry has its own ``max_total_fee``; ``max_total_fee``
    still caps ``gas_limit * max_fee_per_gas``.
    """
    base = POLICY_BY_CHAIN_ID.get(chain_id, DEFAULT_POLICY)
    # A per-chain policy with its own gas ceiling keeps it; only the stock ceiling is raised.
    raised = has_key_authorization and base.max_gas == DEFAULT_POLICY.max_gas
    max_gas = DEFAULT_KEY_AUTHORIZATION_MAX_GAS if raised else base.max_gas
    if not overrides and max_gas == base.max_gas:
        return base
    overrides = overrides or {}
    # A key authorization's larger gas default keeps the base fee budget per unit of gas. A
    # per-chain policy with its own fee budget keeps it.
    max_total_fee = (
        base.max_total_fee * DEFAULT_KEY_AUTHORIZATION_MAX_GAS // base.max_gas
        if raised
        and "max_gas" not in overrides
        and base.max_total_fee == DEFAULT_POLICY.max_total_fee
        else base.max_total_fee
    )

    return Policy(
        max_gas=overrides.get("max_gas", max_gas),
        max_fee_per_gas=overrides.get("max_fee_per_gas", base.max_fee_per_gas),
        max_priority_fee_per_gas=overrides.get(
            "max_priority_fee_per_gas", base.max_priority_fee_per_gas
        ),
        max_total_fee=overrides.get("max_total_fee", max_total_fee),
        max_validity_window_seconds=overrides.get(
            "max_validity_window_seconds", base.max_validity_window_seconds
        ),
    )


def _max_policy_total_fee(  # pyright: ignore[reportUnusedFunction]  # used by the sponsor budget
    overrides: Mapping[str, int] | None = None,
) -> int:
    """The largest total fee one sponsored transaction can declare under the policy.

    Takes the largest, over every chain, of ``max_total_fee`` bounded by
    ``max_gas * max_fee_per_gas`` (key authorization defaults included), so an
    aggregate budget derived from it still holds that many maximum-budget transactions.
    Equivalent to mppx's ``maxPolicyTotalFee``.
    """

    def total_fee(chain_id: int) -> int:
        policy = get_policy(chain_id, overrides, has_key_authorization=True)
        return min(policy.max_gas * policy.max_fee_per_gas, policy.max_total_fee)

    # No chain has ID -1, so it reads the policy of a chain without an entry.
    return max(total_fee(chain_id) for chain_id in (-1, *POLICY_BY_CHAIN_ID))


def _get_payer_policy(  # pyright: ignore[reportUnusedFunction]  # used by charge and session builders
    chain_id: int, overrides: Mapping[str, int] | None = None
) -> Policy:
    # Sender-funded builders reserve up to one million gas even for a small
    # transfer. Permit that floor at the default per-gas ceiling (0.1 USD).
    return get_policy(chain_id, {"max_total_fee": 100_000_000_000_000_000, **(overrides or {})})
