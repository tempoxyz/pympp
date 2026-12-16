"""Tests for unit conversion utilities."""

import pytest

from mpp._units import format_units, parse_units, transform_units


class TestFormatUnits:
    @pytest.mark.parametrize(
        ("value", "decimals", "expected"),
        [
            (10_000, 6, "0.01"),
            (1_500_000, 6, "1.5"),
            (3_000_000, 6, "3"),
            (0, 6, "0"),
            (25, 6, "0.000025"),
            (-1_250_000, 6, "-1.25"),
            (100, 0, "100"),
        ],
    )
    def test_formats_base_units(self, value: int, decimals: int, expected: str) -> None:
        assert format_units(value, decimals) == expected
        assert parse_units(expected.lstrip("-"), decimals) == abs(value)


class TestParseUnits:
    def test_whole_number(self) -> None:
        assert parse_units("1", 6) == 1_000_000

    def test_decimal(self) -> None:
        assert parse_units("1.5", 6) == 1_500_000

    def test_small_decimal(self) -> None:
        assert parse_units("0.000025", 6) == 25

    def test_zero_decimals(self) -> None:
        assert parse_units("100", 0) == 100

    def test_large_amount(self) -> None:
        assert parse_units("10", 6) == 10_000_000

    def test_amount_beyond_decimal_precision_is_exact(self) -> None:
        assert parse_units("123456789012.345678901234567891", 18) == (
            123456789012345678901234567891
        )
        assert parse_units("1234567890123456789012345678901", 0) == (
            1234567890123456789012345678901
        )

    def test_zero(self) -> None:
        assert parse_units("0", 6) == 0

    def test_invalid_amount(self) -> None:
        with pytest.raises(ValueError, match="Invalid amount"):
            parse_units("abc", 6)

    def test_fractional_base_units(self) -> None:
        with pytest.raises(ValueError, match="fractional base units"):
            parse_units("0.0000001", 6)


class TestTransformUnits:
    def test_converts_amount(self) -> None:
        result = transform_units(
            {
                "amount": "1",
                "decimals": 6,
                "currency": "0x123",
            }
        )
        assert result["amount"] == "1000000"
        assert result["currency"] == "0x123"
        assert "decimals" not in result

    def test_converts_suggested_deposit(self) -> None:
        result = transform_units(
            {
                "amount": "0.000025",
                "decimals": 6,
                "unitType": "llm_token",
                "suggestedDeposit": "10",
            }
        )
        assert result["amount"] == "25"
        assert result["suggestedDeposit"] == "10000000"
        assert "decimals" not in result

    def test_no_decimals_passthrough(self) -> None:
        request = {"amount": "1000000", "currency": "0x123"}
        result = transform_units(request)
        assert result == request

    def test_none_suggested_deposit(self) -> None:
        result = transform_units(
            {
                "amount": "1",
                "decimals": 6,
                "suggestedDeposit": None,
            }
        )
        assert result["amount"] == "1000000"
        assert result["suggestedDeposit"] is None

    def test_no_mutation(self) -> None:
        original = {"amount": "1", "decimals": 6}
        transform_units(original)
        assert "decimals" in original
        assert original["amount"] == "1"


class TestParseUnitsEdgeCases:
    def test_negative_raises(self) -> None:
        with pytest.raises(ValueError, match="non-negative"):
            parse_units("-1", 6)

    def test_negative_fractional_raises(self) -> None:
        with pytest.raises(ValueError, match="non-negative"):
            parse_units("-0.01", 6)

    def test_nan_raises(self) -> None:
        with pytest.raises(ValueError, match="finite"):
            parse_units("NaN", 6)

    def test_infinity_raises(self) -> None:
        with pytest.raises(ValueError, match="finite"):
            parse_units("Infinity", 6)

    def test_negative_infinity_raises(self) -> None:
        with pytest.raises(ValueError, match="finite"):
            parse_units("-Infinity", 6)

    def test_empty_string_raises(self) -> None:
        with pytest.raises(ValueError, match="required"):
            parse_units("", 6)

    def test_whitespace_only_raises(self) -> None:
        with pytest.raises(ValueError, match="required"):
            parse_units("   ", 6)

    def test_whitespace_stripped(self) -> None:
        assert parse_units(" 1.5 ", 6) == 1_500_000

    def test_tiny_exponent_rejected_without_huge_power(self) -> None:
        with pytest.raises(ValueError, match="fractional base units"):
            parse_units("1e-1000000000", 6)

    def test_huge_exponent_rejected_without_huge_power(self) -> None:
        with pytest.raises(ValueError, match="Invalid amount"):
            parse_units("1e1000000000", 6)

    def test_zero_with_extreme_exponent(self) -> None:
        assert parse_units("0e-1000000000", 6) == 0
        assert parse_units("0e1000000000", 6) == 0

    def test_uint256_bound(self) -> None:
        max_uint256 = 2**256 - 1
        assert parse_units(str(max_uint256), 0) == max_uint256
        assert parse_units("1e77", 0) == 10**77
        with pytest.raises(ValueError, match="Invalid amount"):
            parse_units("1e78", 0)
