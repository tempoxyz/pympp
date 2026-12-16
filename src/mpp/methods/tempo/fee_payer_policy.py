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


# Installing a scoped access key writes its limits and permissions on first use.
DEFAULT_KEY_AUTHORIZATION_MAX_GAS = 8_000_000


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
    replaces that default. As in mppx, ``max_total_fee`` keeps its
    default and still caps ``gas_limit * max_fee_per_gas``: at 20 gwei the default
    covers 2,500,000 gas, so sponsoring a larger key authorization transaction
    also needs a ``max_total_fee`` override.
    """
    base = POLICY_BY_CHAIN_ID.get(chain_id, DEFAULT_POLICY)
    # A per-chain policy with its own gas ceiling keeps it; only the stock ceiling is raised.
    max_gas = (
        DEFAULT_KEY_AUTHORIZATION_MAX_GAS
        if has_key_authorization and base.max_gas == DEFAULT_POLICY.max_gas
        else base.max_gas
    )
    if not overrides and max_gas == base.max_gas:
        return base
    overrides = overrides or {}

    return Policy(
        max_gas=overrides.get("max_gas", max_gas),
        max_fee_per_gas=overrides.get("max_fee_per_gas", base.max_fee_per_gas),
        max_priority_fee_per_gas=overrides.get(
            "max_priority_fee_per_gas", base.max_priority_fee_per_gas
        ),
        max_total_fee=overrides.get("max_total_fee", base.max_total_fee),
        max_validity_window_seconds=overrides.get(
            "max_validity_window_seconds", base.max_validity_window_seconds
        ),
    )


def _get_payer_policy(  # pyright: ignore[reportUnusedFunction]  # used by charge and session builders
    chain_id: int, overrides: Mapping[str, int] | None = None
) -> Policy:
    # Sender-funded builders reserve up to one million gas even for a small
    # transfer. Permit that floor at the default per-gas ceiling (0.1 USD).
    return get_policy(chain_id, {"max_total_fee": 100_000_000_000_000_000, **(overrides or {})})
