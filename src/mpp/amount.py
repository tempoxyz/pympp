"""A token amount in atomic base units, parsed once from the wire.

MPP carries amounts as base-10 strings of base units (for example ``"14999"``). ``Amount``
parses that string a single time, from ASCII digits only, into an integer, and keeps the
token's decimals when they are known. Converting to another unit floors: a conversion never
rounds an amount up, so a spending limit or a recorded payment can't exceed what was
quoted (mppx #899).

Example:
    >>> Amount.parse("14999", decimals=6).floor_to(2).atomic
    1
    >>> Amount.from_units("0.10", decimals=6).atomic
    100000
"""

from __future__ import annotations

from decimal import Decimal
from typing import TYPE_CHECKING, Any, ClassVar, Final

from pydantic_core import core_schema

from mpp._units import format_units, parse_units

if TYPE_CHECKING:
    from pydantic import GetCoreSchemaHandler

__all__ = ["Amount"]

_MAX_ATOMIC: Final = 2**256 - 1
_MAX_DECIMALS: Final = 255
_ASCII_DIGITS: Final = frozenset("0123456789")


class Amount:
    """An amount in a token's atomic base units, with its decimals when known.

    Wire amounts are strings; ``parse`` turns one into an ``Amount``, and ``str(amount)``
    writes it back in canonical form (no leading zeros). The value is a non-negative integer
    that fits a ``uint256``. ``decimals`` is ``None`` for an amount read from a request,
    which doesn't carry them.

    Equality compares both fields. Ordering and arithmetic compare base units and raise
    ``ValueError`` when both amounts name decimals and they differ.
    """

    __slots__ = ("_atomic", "_decimals")
    _atomic: int
    _decimals: int | None

    MAX_ATOMIC: ClassVar[int] = _MAX_ATOMIC
    """Largest amount: ``2**256 - 1``, a ``uint256`` on chain."""

    def __init__(self, atomic: int, decimals: int | None = None) -> None:
        """Build an amount from an integer count of base units.

        Raises:
            ValueError: If ``atomic`` is not an integer in ``0..2**256-1`` or ``decimals`` is
                not ``None`` or an integer in ``0..255``.
        """
        if isinstance(atomic, bool) or not isinstance(atomic, int):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise ValueError("amount must be an integer in base units")
        if not 0 <= atomic <= _MAX_ATOMIC:
            raise ValueError("amount must be a non-negative integer that fits a uint256")
        if decimals is not None and (
            isinstance(decimals, bool)
            or not isinstance(decimals, int)  # pyright: ignore[reportUnnecessaryIsInstance]
            or not 0 <= decimals <= _MAX_DECIMALS
        ):
            raise ValueError("decimals must be an integer from 0 to 255")
        object.__setattr__(self, "_atomic", atomic)
        object.__setattr__(self, "_decimals", decimals)

    @classmethod
    def parse(cls, value: str, *, decimals: int | None = None) -> Amount:
        """Parse a wire amount: a string of ASCII digits in base units.

        Leading zeros are accepted and the value compared numerically, as the specs
        require of receivers. A sign, whitespace, a decimal point, an exponent and
        non-ASCII digits are rejected.

        Raises:
            ValueError: If ``value`` is not such a string or exceeds a ``uint256``.
        """
        if not isinstance(value, str) or not value or not _ASCII_DIGITS.issuperset(value):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise ValueError("amount must be a string of ASCII digits in base units")
        # Bound the length before converting: int() on a huge digit string is quadratic.
        significant = value.lstrip("0")
        if len(significant) > 78:
            raise ValueError("amount must fit a uint256")
        return cls(int(significant or "0"), decimals)

    @classmethod
    def from_units(cls, value: str | Decimal, *, decimals: int) -> Amount:
        """Convert a token-unit amount, such as ``"0.10"``, to base units exactly.

        Significant digits beyond ``decimals`` are rejected rather than rounded, so the
        conversion can never raise the amount. Trailing zeros are accepted.

        Raises:
            ValueError: If ``value`` is not a finite non-negative decimal or has more
                fractional digits than ``decimals`` allows.
        """
        if isinstance(decimals, bool) or not isinstance(decimals, int) or decimals < 0:  # pyright: ignore[reportUnnecessaryIsInstance]
            raise ValueError("decimals must be a non-negative integer")
        if isinstance(value, Decimal):
            if not value.is_finite():
                raise ValueError("amount must be finite")
            value = format(value, "f")
        elif not isinstance(value, str):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise ValueError("amount must be a decimal string or Decimal in token units")
        return cls(parse_units(value, decimals), decimals)

    @property
    def atomic(self) -> int:
        """The amount in base units."""
        return self._atomic

    @property
    def decimals(self) -> int | None:
        """The token's decimals, or ``None`` when unknown."""
        return self._decimals

    @property
    def is_zero(self) -> bool:
        """Whether the amount is zero."""
        return self._atomic == 0

    def with_decimals(self, decimals: int) -> Amount:
        """The same amount with its decimals set.

        Raises:
            ValueError: If the amount already has different decimals.
        """
        if self._decimals is not None and self._decimals != decimals:
            raise ValueError(f"amount has {self._decimals} decimals, not {decimals}")
        return Amount(self._atomic, decimals)

    def floor_to(self, decimals: int) -> Amount:
        """Convert to a unit with ``decimals`` places, rounding down.

        Going to fewer decimals drops the remainder (14999 base units at 6 decimals is 1
        at 2 decimals, never 2); going to more is exact.

        Raises:
            ValueError: If this amount's decimals are unknown.
        """
        if self._decimals is None:
            raise ValueError("amount has no decimals to convert from")
        # Validate the target first: the shift below builds a power of ten from it.
        target = Amount(0, decimals).decimals
        assert target is not None
        shift = target - self._decimals
        atomic = self._atomic * 10**shift if shift >= 0 else self._atomic // 10**-shift
        return Amount(atomic, target)

    def to_units(self) -> str:
        """The amount in token units as a decimal string, such as ``"0.1"``.

        Raises:
            ValueError: If the decimals are unknown.
        """
        if self._decimals is None:
            raise ValueError("amount has no decimals to format with")
        return format_units(self._atomic, self._decimals)

    def _compatible(self, other: Amount) -> None:
        if (
            self._decimals is not None
            and other._decimals is not None
            and self._decimals != other._decimals
        ):
            raise ValueError(
                f"amounts have different decimals ({self._decimals} and {other._decimals})"
            )

    def _joined(self, atomic: int, other: Amount) -> Amount:
        return Amount(atomic, self._decimals if self._decimals is not None else other._decimals)

    def __add__(self, other: object) -> Amount:
        if not isinstance(other, Amount):
            return NotImplemented
        self._compatible(other)
        return self._joined(self._atomic + other._atomic, other)

    def __sub__(self, other: object) -> Amount:
        if not isinstance(other, Amount):
            return NotImplemented
        self._compatible(other)
        return self._joined(self._atomic - other._atomic, other)

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Amount):
            return NotImplemented
        self._compatible(other)
        return self._atomic < other._atomic

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Amount):
            return NotImplemented
        self._compatible(other)
        return self._atomic <= other._atomic

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Amount):
            return NotImplemented
        self._compatible(other)
        return self._atomic > other._atomic

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Amount):
            return NotImplemented
        self._compatible(other)
        return self._atomic >= other._atomic

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Amount):
            return NotImplemented
        return self._atomic == other._atomic and self._decimals == other._decimals

    def __hash__(self) -> int:
        return hash((self._atomic, self._decimals))

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("Amount is immutable")

    def __reduce__(self) -> tuple[type[Amount], tuple[int, int | None]]:
        # copy and pickle would otherwise restore the slots with setattr, which is refused.
        return (Amount, (self._atomic, self._decimals))

    def __str__(self) -> str:
        """The canonical wire string: base units in decimal, without leading zeros."""
        return str(self._atomic)

    def __repr__(self) -> str:
        if self._decimals is None:
            return f"Amount({self._atomic})"
        return f"Amount({self._atomic}, decimals={self._decimals})"

    @classmethod
    def __get_pydantic_core_schema__(
        cls, source_type: Any, handler: GetCoreSchemaHandler
    ) -> core_schema.CoreSchema:
        """Validate from a wire string (or an ``Amount``) and serialize to the wire string."""
        return core_schema.no_info_after_validator_function(
            _from_wire,
            core_schema.union_schema(
                [core_schema.is_instance_schema(cls), core_schema.str_schema()]
            ),
            serialization=core_schema.plain_serializer_function_ser_schema(str, when_used="always"),
        )


def _from_wire(value: Amount | str) -> Amount:
    return value if isinstance(value, Amount) else Amount.parse(value)
