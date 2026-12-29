"""An EVM address, validated once and compared without regard to case.

``Address`` is a ``str`` that keeps the spelling it was given, so it writes back to the wire
unchanged, but equals and hashes by its lowercase form: a checksummed and a lowercase
spelling of one address compare equal with no ``.lower()`` at each use.

Example:
    >>> Address("0xAbCdEf0123456789aBcDeF0123456789AbCdEf01") == Address(
    ...     "0xabcdef0123456789abcdef0123456789abcdef01"
    ... )
    True
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, Final

from pydantic_core import core_schema

if TYPE_CHECKING:
    from pydantic import GetCoreSchemaHandler

__all__ = ["Address"]

_ADDRESS_RE: Final = re.compile(r"0x[0-9a-fA-F]{40}")


class Address(str):
    """A validated EVM address.

    Construct it from a string spelling of a 20-byte address (``0x`` and 40 hex digits, in any
    case). The checksum is not verified. The string value is the spelling given;
    ``normalized`` is the lowercase form that equality and hashing use. Equality against a
    plain string also ignores case, so it is safe to compare with raw wire or RPC values; a
    plain mixed-case string hashes differently, so key a set or dict by ``normalized`` (or
    by ``Address`` values) rather than mixing spellings.
    """

    normalized: str
    """The lowercase spelling, computed once."""

    def __new__(cls, value: str) -> Address:
        """Validate ``value``.

        Raises:
            ValueError: If ``value`` is not ``0x`` followed by 40 hex digits.
        """
        if not isinstance(value, str) or _ADDRESS_RE.fullmatch(value) is None:  # pyright: ignore[reportUnnecessaryIsInstance]
            raise ValueError("address must be 0x followed by 40 hex digits")
        self = super().__new__(cls, value)
        self.normalized = value.lower()
        return self

    @classmethod
    def parse(cls, value: str) -> Address:
        """Validate ``value``, as ``Address(value)`` does; an ``Address`` is returned as is."""
        return value if isinstance(value, Address) else cls(value)

    @classmethod
    def is_valid(cls, value: object) -> bool:
        """Whether ``value`` is a string spelling of a 20-byte address."""
        return isinstance(value, str) and _ADDRESS_RE.fullmatch(value) is not None

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, str):
            return NotImplemented
        return self.normalized == (
            other.normalized if isinstance(other, Address) else other.lower()
        )

    def __ne__(self, other: object) -> bool:
        result = self.__eq__(other)
        return result if result is NotImplemented else not result

    def __hash__(self) -> int:
        return hash(self.normalized)

    def __repr__(self) -> str:
        return f"Address({str.__repr__(self)})"

    def __reduce__(self) -> tuple[type[Address], tuple[str]]:
        return (Address, (str(self),))

    @classmethod
    def __get_pydantic_core_schema__(
        cls, source_type: Any, handler: GetCoreSchemaHandler
    ) -> core_schema.CoreSchema:
        """Validate from a string; serialize back to the spelling it was given."""
        return core_schema.no_info_after_validator_function(
            cls.parse,
            core_schema.str_schema(),
            serialization=core_schema.plain_serializer_function_ser_schema(str, when_used="always"),
        )
