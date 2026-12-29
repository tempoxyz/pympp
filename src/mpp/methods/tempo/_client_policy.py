"""Charge policy for the Tempo client: the chain, amount and recipient limits a
Challenge must meet, and the Challenge fields they read.

:mod:`mpp.methods.tempo.client` imports this module and binds the functions that
take ``self`` as ``TempoMethod`` methods.
"""

from __future__ import annotations

import re
from decimal import Decimal
from typing import TYPE_CHECKING, Any

from mpp._typing import is_dict, is_list
from mpp.address import Address
from mpp.amount import Amount
from mpp.errors import _printable

if TYPE_CHECKING:
    from collections.abc import Sequence

    from mpp.methods.tempo.client import TempoMethod

__all__ = [
    "_ATOMIC_AMOUNT_RE",
    "_challenge_chain_id",
    "_check_allowed_chain_id",
    "_check_amount_caps",
    "_check_charge_policy",
    "_check_expected_recipients",
    "_check_recipient_addresses",
    "_has_server_memo",
    "_is_payable_currency",
    "MAX_AMOUNT_DECIMALS_DEPRECATED",
    "_parse_max_atomic_amount",
    "_resolve_currencies",
    "_resolve_max_amount",
    "_server_memo",
]


_ATOMIC_AMOUNT_RE = re.compile(r"[0-9]+")

MAX_AMOUNT_DECIMALS_DEPRECATED = (
    "max_amount_decimals is deprecated; pass max_amount as "
    "Amount.from_units(value, decimals=...) instead."
)


# Every TIP-20 token address starts with ``0x20c0`` followed by ten zero bytes.
_TIP20_ADDRESS_RE = re.compile(r"0x20c0{21}[0-9a-f]{16}", re.IGNORECASE)

# Zero in at most the 78 digits a uint256 amount can have.
_ZERO_AMOUNT_RE = re.compile(r"0{0,78}")


def _is_payable_currency(request: dict[str, Any]) -> bool:
    """Whether a charge's currency is one the client may pay.

    A paid charge calls its currency to transfer it, at the payer's gas cost unless
    sponsored, so only a TIP-20 token, whose transfer cost the protocol fixes, may be
    that call target, as the Tempo charge spec requires. A zero-amount proof calls
    nothing. Values that aren't strings are never coerced, and the amount is compared
    as text, so an oversized one is neither parsed nor scanned.
    """
    currency = request.get("currency")
    if isinstance(currency, str) and _TIP20_ADDRESS_RE.fullmatch(currency):
        return True
    amount = request.get("amount")
    return isinstance(amount, str) and _ZERO_AMOUNT_RE.fullmatch(amount) is not None


def _check_charge_policy(
    self: TempoMethod, request: dict[str, Any], expected_chain_id: int | None
) -> None:
    """Reject a challenge whose currency, chain, recipients, amount or split memos violate the
    policy.

    Runs during challenge selection and again before signing.
    """
    # Only a TIP-20 currency may be paid, as the Tempo charge spec requires.
    if not _is_payable_currency(request):
        currency = request.get("currency")
        # Selection discards this message, so only the start of the currency is read.
        shown = f": {_printable(currency[:67], 66)}" if isinstance(currency, str) else ""
        raise ValueError(f"Tempo charge currency is not a TIP-20 token address{shown}.")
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


def _check_allowed_chain_id(self: TempoMethod, chain_id: int | None) -> None:
    """Reject a payment chain outside ``allowed_chain_ids``.

    An unknown chain is only rejected by an empty allowlist; signing
    always resolves the chain first, so it is checked again then.
    """
    allowed = self.allowed_chain_ids
    if allowed is None:
        return
    if not allowed or (chain_id is not None and chain_id not in allowed):
        raise ValueError(f"Chain ID not allowed: {chain_id if chain_id is not None else 'unknown'}")


def _check_amount_caps(self: TempoMethod, request: dict[str, Any]) -> None:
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
        amount = Amount.parse(request["amount"]).atomic
    except (KeyError, ValueError) as error:
        raise ValueError("Challenge amount must be an integer in base units") from error
    if max_atomic is not None and amount > max_atomic:
        raise ValueError("Tempo charge amount exceeds max_atomic_amount.")
    if max_token is not None and amount > max_token:
        raise ValueError("Tempo charge amount exceeds max_amount.")


def _check_expected_recipients(self: TempoMethod, request: dict[str, Any]) -> None:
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


def _check_recipient_addresses(request: dict[str, Any]) -> None:
    """Reject a primary or split recipient that is not a 20-byte hex address.

    The transfer calldata embeds each recipient as one ABI word, so a longer
    value would spill into the amount word and sign a transfer the amount caps
    never saw.
    """
    recipient = request.get("recipient")
    if not isinstance(recipient, str) or not Address.is_valid(recipient):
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
        if not isinstance(split_recipient, str) or not Address.is_valid(split_recipient):
            raise ValueError(
                f"Challenge split recipient is not a valid address: {split_recipient!r}"
            )


def _resolve_currencies(currencies: Sequence[str]) -> tuple[str, ...]:
    """Validate and deduplicate an ordered currency list, preserving order."""
    if isinstance(currencies, str):
        raise ValueError("currencies must be a sequence of addresses, not a string")
    seen: set[str] = set()
    resolved: list[str] = []
    for currency in currencies:
        if not isinstance(currency, str) or not Address.is_valid(currency):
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


def _resolve_max_amount(
    value: str | Decimal | Amount, decimals: int | None, *, intent: str = "charge"
) -> Amount:
    """Resolve a token-unit cap to an exact :class:`~mpp.amount.Amount`.

    An :class:`~mpp.amount.Amount` is used as given (without decimals it is a base-unit cap);
    ``decimals`` is the deprecated way to say what a string or ``Decimal`` is denominated in.
    Significant fractional digits beyond the decimals are rejected instead of rounded, so the
    conversion can never raise the cap. Trailing zeros are accepted.
    """
    if isinstance(value, Amount):
        if decimals is not None and value.decimals not in (None, decimals):
            raise ValueError("max_amount_decimals must match the decimals of max_amount")
        return value
    if decimals is None:
        raise ValueError(f"Tempo {intent} max_amount requires max_amount_decimals.")
    if isinstance(decimals, bool) or not isinstance(decimals, int) or decimals < 0:  # pyright: ignore[reportUnnecessaryIsInstance]
        raise ValueError("max_amount_decimals must be a non-negative integer")
    if not isinstance(value, str | Decimal):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise ValueError(
            "max_amount must be an Amount, a decimal string or Decimal in token units; "
            "use max_atomic_amount for base units"
        )
    try:
        return Amount.from_units(
            value.strip() if isinstance(value, str) else value, decimals=decimals
        )
    except ValueError as error:
        raise ValueError(f"Invalid max_amount {value!r} for Tempo {intent}: {error}") from None
