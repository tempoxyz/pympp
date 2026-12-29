"""Typed amounts and addresses: parsed once at the boundary, written back as wire strings."""

from __future__ import annotations

import copy
import pickle
import warnings
from decimal import Decimal
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from mpp import Challenge, Receipt
from mpp.address import Address
from mpp.amount import Amount
from mpp.methods.stripe.crypto_payment_recorder import record_crypto_payment, recorded_cents
from mpp.methods.tempo import PATH_USD, TempoAccount
from mpp.methods.tempo.client import TempoMethod, _tempo_method
from mpp.methods.tempo.schemas import ChargeRequest, Split
from mpp.methods.tempo.session.client import SessionMethod
from tests.test_stripe_machine_payments import FakeStripeClient

KEY = "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
RECIPIENT = "0x742d35Cc6634c0532925a3b844bC9e7595F8fE00"


class TestAmountParse:
    @pytest.mark.parametrize(
        ("wire", "atomic"),
        [("0", 0), ("1", 1), ("14999", 14999), ("0100", 100), ("00", 0), ("9" * 30, 10**30 - 1)],
    )
    def test_parses_ascii_digits(self, wire: str, atomic: int) -> None:
        amount = Amount.parse(wire)
        assert amount.atomic == atomic
        assert amount.decimals is None
        assert str(amount) == str(atomic)  # canonical: no leading zeros

    @pytest.mark.parametrize(
        "wire",
        [
            "",
            " 1",
            "1 ",
            "+1",
            "-1",
            "1.5",
            "1e3",
            "0x10",
            "1_000",
            "\u0663",  # an Arabic-Indic digit, which int() would accept
            "\u00b2",  # a superscript digit, which str.isdigit() would accept
            "1\n",
        ],
    )
    def test_rejects_anything_but_ascii_digits(self, wire: str) -> None:
        with pytest.raises(ValueError, match="ASCII digits"):
            Amount.parse(wire)

    def test_rejects_non_strings(self) -> None:
        with pytest.raises(ValueError, match="ASCII digits"):
            Amount.parse(5)  # type: ignore[arg-type]

    def test_bounds_the_value_to_a_uint256(self) -> None:
        assert Amount.parse(str(2**256 - 1)).atomic == Amount.MAX_ATOMIC
        with pytest.raises(ValueError, match="uint256"):
            Amount.parse(str(2**256))
        # A long run of leading zeros is not a long number, and is not converted either.
        assert Amount.parse("0" * 100_000 + "7").atomic == 7
        with pytest.raises(ValueError, match="uint256"):
            Amount.parse("9" * 100_000)

    def test_is_immutable_and_hashable(self) -> None:
        amount = Amount(5, 6)
        with pytest.raises(AttributeError):
            amount.atomic = 6  # type: ignore[misc]
        assert {amount: 1}[Amount(5, 6)] == 1
        assert repr(amount) == "Amount(5, decimals=6)"
        assert repr(Amount(5)) == "Amount(5)"

    @pytest.mark.parametrize(
        ("atomic", "decimals"),
        [(-1, None), (True, None), (1.5, None), (1, -1), (1, 256), (1, True)],
    )
    def test_constructor_validates(self, atomic: Any, decimals: Any) -> None:
        with pytest.raises(ValueError):
            Amount(atomic, decimals)


class TestAmountCopy:
    @pytest.mark.parametrize("decimals", [None, 6])
    def test_copy_deepcopy_and_pickle_round_trip(self, decimals: int | None) -> None:
        amount = Amount(5, decimals)
        for clone in (
            copy.copy(amount),
            copy.deepcopy(amount),
            pickle.loads(pickle.dumps(amount)),
        ):
            assert clone == amount
            assert clone.decimals == decimals


class TestAmountUnits:
    def test_from_units(self) -> None:
        amount = Amount.from_units("0.10", decimals=6)
        assert amount == Amount(100_000, 6)
        assert amount.to_units() == "0.1"
        assert Amount.from_units(Decimal("1.5"), decimals=6).atomic == 1_500_000
        assert Amount.from_units("1.000000", decimals=2).atomic == 100  # trailing zeros are fine

    @pytest.mark.parametrize(
        ("value", "decimals"),
        [("0.0000005", 6), ("1.001", 2), (Decimal("0.001"), 2), ("0.9999999999", 6)],
    )
    def test_from_units_never_rounds(self, value: str | Decimal, decimals: int) -> None:
        with pytest.raises(ValueError, match="fractional base units"):
            Amount.from_units(value, decimals=decimals)

    @pytest.mark.parametrize("value", ["-1", "abc", "NaN", Decimal("Infinity"), ""])
    def test_from_units_rejects_malformed_values(self, value: str | Decimal) -> None:
        with pytest.raises(ValueError):
            Amount.from_units(value, decimals=6)

    @pytest.mark.parametrize(
        ("raw", "cents"),
        [
            # mppx #899: a conversion floors, so 14999 raw units are one cent, never two.
            (14999, 1),
            (15000, 1),
            (19999, 1),
            (20000, 2),
            (9999, 0),
            (0, 0),
            (10**30 + 9999, 10**26),
        ],
    )
    def test_floor_to_never_rounds_up(self, raw: int, cents: int) -> None:
        floored = Amount(raw, 6).floor_to(2)
        assert floored == Amount(cents, 2)
        assert floored.atomic * 10**4 <= raw

    def test_floor_to_more_decimals_is_exact(self) -> None:
        assert Amount(1, 2).floor_to(6) == Amount(10_000, 6)
        assert Amount(7, 6).floor_to(6) == Amount(7, 6)

    def test_floor_to_needs_known_decimals(self) -> None:
        with pytest.raises(ValueError, match="no decimals"):
            Amount(1).floor_to(2)
        with pytest.raises(ValueError, match="no decimals"):
            Amount(1).to_units()
        with pytest.raises(ValueError):
            Amount(1, 6).floor_to(-1)

    @given(raw=st.integers(0, 2**200), decimals=st.integers(0, 30), target=st.integers(0, 30))
    def test_floor_to_is_the_greatest_amount_not_above(
        self, raw: int, decimals: int, target: int
    ) -> None:
        floored = Amount(raw, decimals).floor_to(target)
        # Compare exactly, as fractions of a token: floored <= original < floored + 1 unit.
        assert floored.atomic * 10**decimals <= raw * 10**target
        assert raw * 10**target < (floored.atomic + 1) * 10**decimals

    def test_with_decimals(self) -> None:
        assert Amount(5).with_decimals(6) == Amount(5, 6)
        assert Amount(5, 6).with_decimals(6) == Amount(5, 6)
        with pytest.raises(ValueError, match="6 decimals"):
            Amount(5, 6).with_decimals(2)


class TestAmountArithmetic:
    def test_orders_by_base_units(self) -> None:
        assert Amount(1) < Amount(2, 6)
        assert Amount(2, 6) >= Amount(2)
        assert Amount(3, 6) > Amount(2, 6)
        assert Amount(2) <= Amount(2)

    def test_refuses_to_mix_decimals(self) -> None:
        with pytest.raises(ValueError, match="different decimals"):
            _ = Amount(1, 6) < Amount(1, 2)
        with pytest.raises(ValueError, match="different decimals"):
            _ = Amount(1, 6) + Amount(1, 2)

    def test_add_and_subtract(self) -> None:
        assert Amount(1) + Amount(2, 6) == Amount(3, 6)
        assert Amount(5, 6) - Amount(2) == Amount(3, 6)
        with pytest.raises(ValueError, match="non-negative"):
            _ = Amount(1) - Amount(2)

    def test_equality_ignores_other_types(self) -> None:
        assert Amount(1) != 1
        assert Amount(1) != "1"
        with pytest.raises(TypeError):
            _ = Amount(1) < 2  # type: ignore[operator]


class TestAddress:
    MIXED = "0xAbCdEf0123456789aBcDeF0123456789AbCdEf01"

    def test_compares_case_insensitively_and_keeps_its_spelling(self) -> None:
        address = Address(self.MIXED)
        assert str(address) == self.MIXED  # the wire spelling is unchanged
        assert address.normalized == self.MIXED.lower()
        assert address == Address(self.MIXED.lower())
        assert address == self.MIXED.lower()
        assert address == self.MIXED.upper().replace("0X", "0x")
        assert address != "0x" + "11" * 20
        assert address != 5
        assert hash(address) == hash(Address(self.MIXED.upper().replace("0X", "0x")))

    @pytest.mark.parametrize(
        "value", ["", "0x", "0x1234", "0x" + "1" * 39, "0x" + "1" * 41, "0x" + "g" * 40, "1" * 40]
    )
    def test_rejects_anything_but_twenty_bytes(self, value: str) -> None:
        with pytest.raises(ValueError, match="40 hex digits"):
            Address(value)
        assert not Address.is_valid(value)

    def test_parse_and_pickle(self) -> None:
        address = Address(self.MIXED)
        assert Address.parse(address) is address
        assert pickle.loads(pickle.dumps(address)) == address
        assert repr(address) == f"Address('{self.MIXED}')"
        assert not Address.is_valid(5)


class TestRequestParsing:
    WIRE = {
        "amount": "0100",
        "currency": PATH_USD,
        "recipient": RECIPIENT,
        "methodDetails": {"splits": [{"amount": "5", "recipient": RECIPIENT.lower()}]},
    }

    def test_charge_request_parses_typed_values(self) -> None:
        request = ChargeRequest.model_validate(self.WIRE)
        assert request.amount == Amount(100)
        assert request.recipient == RECIPIENT.lower()
        assert isinstance(request.currency, Address)
        splits = request.methodDetails.splits
        assert splits is not None
        assert splits[0].amount == Amount(5)
        assert isinstance(splits[0].recipient, Address)

    def test_wire_format_stays_strings(self) -> None:
        dumped = ChargeRequest.model_validate(self.WIRE).model_dump(exclude_none=True)
        assert dumped["amount"] == "100"
        assert dumped["recipient"] == RECIPIENT  # spelling preserved
        assert dumped["methodDetails"]["splits"][0] == {
            "amount": "5",
            "recipient": RECIPIENT.lower(),
        }
        assert ChargeRequest.model_validate(dumped) == ChargeRequest.model_validate(self.WIRE)

    @pytest.mark.parametrize("amount", ["1.5", "-1", " 1", "abc", "", 1, None])
    def test_charge_request_rejects_malformed_amounts(self, amount: Any) -> None:
        with pytest.raises(ValidationError):
            ChargeRequest.model_validate({**self.WIRE, "amount": amount})

    def test_split_rejects_malformed_values(self) -> None:
        with pytest.raises(ValidationError):
            Split.model_validate({"amount": "1.5", "recipient": RECIPIENT})
        with pytest.raises(ValidationError):
            Split.model_validate({"amount": "1", "recipient": "0x1234"})


class TestStripeRecording:
    @pytest.mark.parametrize("network", ["tempo", "base", "solana"])
    @pytest.mark.parametrize(
        ("amount", "cents"), [("14999", 1), ("15000", 1), ("19999", 1), ("20000", 2), ("9999", 0)]
    )
    def test_recorded_cents_floor(self, network: str, amount: str, cents: int) -> None:
        assert recorded_cents(network, {"amount": amount}) == cents

    async def test_records_14999_raw_units_as_one_cent(self) -> None:
        client = FakeStripeClient()
        await record_crypto_payment(
            client=client,
            network="tempo",
            metadata=None,
            credential=None,
            request={"amount": "14999"},
            receipt=Receipt.success("0xtest", method="tempo"),
        )
        params, _ = client.payment_intents.calls[0]
        assert params["amount"] == 1

    def test_malformed_amount_is_not_recorded(self) -> None:
        with pytest.raises(ValueError, match="ASCII digits"):
            recorded_cents("tempo", {"amount": "1.5"})


def _challenge(amount: str) -> Challenge:
    return Challenge(
        id="typed-amounts",
        method="tempo",
        intent="charge",
        realm="api.example.com",
        request={"amount": amount, "currency": PATH_USD, "recipient": RECIPIENT},
    )


class TestMaxAmount:
    def method(self, **policy: Any) -> TempoMethod:
        return _tempo_method(account=TempoAccount.from_key(KEY), currencies=[PATH_USD], **policy)

    def test_accepts_a_typed_cap(self) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            method = self.method(max_amount=Amount.from_units("0.10", decimals=6))
        assert method.can_handle_challenge(_challenge("100000"))
        assert not method.can_handle_challenge(_challenge("100001"))

    def test_a_typed_cap_without_decimals_is_a_base_unit_cap(self) -> None:
        method = self.method(max_amount=Amount(1000))
        assert method.can_handle_challenge(_challenge("1000"))
        assert not method.can_handle_challenge(_challenge("1001"))

    def test_decimals_must_match_a_typed_cap(self) -> None:
        with pytest.warns(DeprecationWarning):
            with pytest.raises(ValueError, match="must match"):
                self.method(max_amount=Amount(1, 6), max_amount_decimals=2)

    def test_separate_decimals_still_work_but_warn(self) -> None:
        with pytest.warns(DeprecationWarning, match="max_amount_decimals is deprecated") as caught:
            method = self.method(max_amount="0.10", max_amount_decimals=6)
        # The warning points at this file, the caller, not at mpp's factory.
        assert caught[0].filename == __file__
        assert method.can_handle_challenge(_challenge("100000"))
        assert not method.can_handle_challenge(_challenge("100001"))

    def test_direct_construction_warns_at_the_caller(self) -> None:
        with pytest.warns(DeprecationWarning, match="max_amount_decimals") as caught:
            TempoMethod(
                account=TempoAccount.from_key(KEY),
                currencies=(PATH_USD,),
                max_amount="1",
                max_amount_decimals=6,
            )
        assert caught[0].filename == __file__

    def test_session_accepts_a_typed_cap_and_warns_for_decimals(self) -> None:
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            typed = SessionMethod(
                account=TempoAccount.from_key(KEY),
                currencies=[PATH_USD],
                max_amount=Amount.from_units("0.10", decimals=6),
            )
        request = {"amount": "100001", "currency": PATH_USD, "recipient": RECIPIENT}
        with pytest.raises(ValueError, match="exceeds max_amount"):
            typed._policy.check(request)  # pyright: ignore[reportPrivateUsage]
        with pytest.warns(DeprecationWarning, match="max_amount_decimals"):
            SessionMethod(
                account=TempoAccount.from_key(KEY),
                currencies=[PATH_USD],
                max_amount="0.10",
                max_amount_decimals=6,
            )
