"""Tempo x402 facilitator recipient binding (``nonce-v1``).

Mirrors mppx's ``src/x402/internal/TempoSettlement.ts``. The facilitator settles
on the payment's chain and pays the seller's ``extra.tempoSettlement`` address on
Tempo. That address sits outside the EIP-3009 signature, so the buyer commits to
it in the authorization nonce, and the facilitator refuses any payment whose
nonce doesn't commit to the recipient it pays.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from mpp._typing import is_mapping

BINDING = "nonce-v1"
"""Value of ``extra.tempoSettlementBinding`` that asks buyers to sign the commitment."""

RECIPIENT_KEY = "tempoSettlement"
"""Key in ``extra`` naming the Tempo payout address."""

BINDING_KEY = "tempoSettlementBinding"
"""Key in ``extra`` asking for the binding."""

SALT_KEY = "tempoSettlementSalt"
"""Key in ``paymentPayload.payload`` carrying the buyer's salt."""

_DOMAIN = b"tempo:x402:settlement:v1"
_ADDRESS_RE = re.compile(r"0x[0-9a-fA-F]{40}")


def recipient_of(accepted: Mapping[str, Any]) -> str | None:
    """Return the Tempo payout address the requirements ask the buyer to bind, or ``None``.

    Raises:
        ValueError: The requirements ask for the binding without a valid address.
    """
    extra = accepted.get("extra")
    if not is_mapping(extra) or extra.get(BINDING_KEY) != BINDING:
        return None
    recipient = extra.get(RECIPIENT_KEY)
    if not isinstance(recipient, str) or not _ADDRESS_RE.fullmatch(recipient):
        raise ValueError(
            f"x402 {BINDING} binding requires a Tempo address in extra.{RECIPIENT_KEY}"
        )
    return recipient


def _word(value: int) -> bytes:
    return value.to_bytes(32, "big")


def nonce(*, chain_id: int, recipient: str, salt: str) -> str:
    """Return the EIP-3009 nonce that commits to the Tempo recipient, chain and salt.

    ``keccak256(abi.encode("tempo:x402:settlement:v1", chainId, recipient, salt))``.
    """
    from eth_utils.crypto import keccak

    encoded = b"".join(
        (
            _word(4 * 32),  # offset of the dynamic string
            _word(chain_id),
            bytes(12) + bytes.fromhex(recipient[2:]),
            bytes.fromhex(salt[2:]),
            _word(len(_DOMAIN)),
            _DOMAIN.ljust((len(_DOMAIN) + 31) // 32 * 32, b"\0"),
        )
    )
    return "0x" + keccak(encoded).hex()
