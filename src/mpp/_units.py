"""Unit conversion utilities for human-readable amounts.

Converts decimal string amounts to base unit integers, matching the
parseUnits behavior in the TypeScript SDK (viem's parseUnits).

Example:
    >>> parse_units("1.5", 6)
    1500000
    >>> parse_units("0.000025", 6)
    25
"""

from __future__ import annotations

from collections.abc import Mapping
from decimal import Decimal, InvalidOperation
from typing import Any

# Base-unit amounts are uint256 on-chain: 2**256 - 1 has 78 digits.
_MAX_DIGITS = 78


def parse_units(value: str, decimals: int) -> int:
    """Convert a human-readable decimal string to base units.

    Args:
        value: Decimal string amount (e.g., "1.5", "0.000025").
        decimals: Number of decimal places for the token.

    Returns:
        Integer amount in base units.

    Raises:
        ValueError: If value is not a valid decimal string, is negative,
            non-finite, or produces fractional base units.
    """
    d = _parse_decimal(value)

    # Scale with integers: Decimal arithmetic rounds to the context precision
    # (28 digits by default) and would silently change large amounts.
    _, digits, exponent = d.as_tuple()
    assert isinstance(exponent, int)
    coefficient = int("".join(map(str, digits)))
    shift = exponent + decimals
    # Bound the shift before any power of ten: the exponent is unbounded, and
    # 10**shift for an input like "1e-1000000000" would take minutes to build.
    if coefficient == 0:
        return 0
    if shift >= 0:
        if len(digits) + shift > _MAX_DIGITS:
            raise ValueError(f"Invalid amount: {value!r} exceeds {_MAX_DIGITS} digits")
        return coefficient * 10**shift

    if -shift > len(digits):
        # coefficient < 10**len(digits) <= 10**-shift, so the remainder is nonzero.
        raise _fractional(value, decimals)
    whole, fraction = divmod(coefficient, 10**-shift)
    if fraction:
        raise _fractional(value, decimals)
    return whole


def format_units(value: int, decimals: int) -> str:
    """Convert base units to a decimal string, the inverse of :func:`parse_units`.

    Matches viem's ``formatUnits``: trailing zeros of the fraction are dropped.

    Example:
        >>> format_units(10000, 6)
        '0.01'
    """
    whole, fraction = divmod(abs(value), 10**decimals)
    digits = str(fraction).rjust(decimals, "0").rstrip("0") if decimals else ""
    sign = "-" if value < 0 else ""
    return f"{sign}{whole}.{digits}" if digits else f"{sign}{whole}"


def _fractional(value: str, decimals: int) -> ValueError:
    return ValueError(f"Amount {value!r} with {decimals} decimals produces fractional base units")


def _parse_decimal(value: str) -> Decimal:
    """Validate a non-negative finite amount without imposing token precision."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("amount is required")

    try:
        d = Decimal(value.strip())
    except InvalidOperation:
        raise ValueError(f"Invalid amount: {value!r}") from None

    if not d.is_finite():
        raise ValueError("amount must be finite")

    if d < 0:
        raise ValueError("amount must be non-negative")

    return d


def transform_units(request: dict[str, Any]) -> dict[str, Any]:
    """Transform request amounts from human-readable to base units.

    If `decimals` is present in the request, converts `amount` and
    optionally `suggestedDeposit` from human-readable decimal strings
    to base unit strings, then removes the `decimals` key.

    If `decimals` is not present, returns the request unchanged.

    Args:
        request: Payment request parameters.

    Returns:
        Request with amounts converted to base units.
    """
    if "decimals" not in request:
        return request

    result = {**request}
    decimals = result.pop("decimals")

    if not isinstance(decimals, int):
        raise ValueError(f"decimals must be an integer, got {type(decimals).__name__}")

    if "amount" in result:
        result["amount"] = str(parse_units(result["amount"], decimals))

    if "suggestedDeposit" in result and result["suggestedDeposit"] is not None:
        result["suggestedDeposit"] = str(parse_units(result["suggestedDeposit"], decimals))

    return result


def normalize_amount(options: Mapping[str, Any]) -> dict[str, Any]:
    """Format Decimal route prices for built-in methods that accept display strings."""
    result = dict(options)
    amount = result.get("amount")
    if isinstance(amount, Decimal):
        if not amount.is_finite() or amount < 0:
            raise ValueError("amount must be finite and non-negative")
        # Session inputs require fixed point. Bound expansion before formatting:
        # token precision fits uint8 and a uint256 has at most 78 integer digits.
        if amount.is_zero():
            result["amount"] = "0"
        else:
            exponent = amount.as_tuple().exponent
            assert isinstance(exponent, int)
            if amount.adjusted() >= 78 or exponent < -255:
                raise ValueError("amount exceeds supported decimal range")
            result["amount"] = format(amount, "f")
    return result
