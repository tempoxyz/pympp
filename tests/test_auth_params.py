"""Round-trip and property tests for the RFC 9110 auth-param tokenizer."""

from __future__ import annotations

import string

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

from mpp._auth_params import (
    _SCHEME_SCAN_RE,  # pyright: ignore[reportPrivateUsage]
    MAX_AUTHORIZATION_SIZE,
    ParseError,
    parse_auth_params,
    payment_scheme_starts,
    split_payment_challenges,
)
from mpp._parsing import _escape_quoted  # pyright: ignore[reportPrivateUsage]

FUZZ = settings(max_examples=300, deadline=None, database=None)

TCHARS = "!#$%&'*+-.^_" + chr(96) + "|~" + string.digits + string.ascii_letters
tokens = st.text(TCHARS, min_size=1, max_size=12)
# A quoted-string holds Latin-1 without control characters other than HTAB.
quoted_text = st.text(
    st.characters(min_codepoint=0x20, max_codepoint=0xFF, exclude_characters="\x7f"),
    max_size=24,
) | st.text('\t\\", Payment=x ', max_size=24)
ows = st.text(" \t", max_size=3)


@st.composite
def auth_params(draw: st.DrawFn) -> tuple[str, dict[str, str]]:
    """An auth-param list as written, with the values it must parse to (names lowercased)."""
    names = draw(st.lists(tokens, max_size=6, unique_by=str.lower))
    expected: dict[str, str] = {}
    parts: list[str] = []
    for name in names:
        value = draw(quoted_text if draw(st.booleans()) else tokens)
        # A token that needs no quotes may still be quoted; anything else must be.
        quoted = draw(st.booleans()) or not (value and all(c in TCHARS for c in value))
        expected[name.lower()] = value
        written = f'"{_escape_quoted(value)}"' if quoted else value
        parts.append(f"{name}{draw(ows)}={draw(ows)}{written}")
    written = parts[0] if parts else ""
    for part in parts[1:]:
        written += draw(ows) + "," + draw(ows) + part
    return written, expected


@FUZZ
@given(auth_params())
def test_auth_params_round_trip(case: tuple[str, dict[str, str]]) -> None:
    written, expected = case
    assert parse_auth_params(written) == expected
    # Surrounding OWS and empty list elements never change the result.
    assert parse_auth_params(f" \t,{written}, ,\t") == expected


@FUZZ
@given(auth_params())
def test_quoted_raw_is_the_value_as_written(case: tuple[str, dict[str, str]]) -> None:
    written, expected = case
    raw: dict[str, str] = {}
    assert parse_auth_params(written, quoted_raw=raw) == expected
    assert set(raw) <= set(expected)
    for name, value in raw.items():
        assert f'"{value}"' in written
        assert parse_auth_params(f'{name}="{value}"') == {name: expected[name]}


@FUZZ
@given(st.lists(auth_params(), min_size=1, max_size=4), st.sampled_from([" ", "  "]))
def test_challenges_split_and_parse_back(
    cases: list[tuple[str, dict[str, str]]], space: str
) -> None:
    # An auth-param named Payment and followed by whitespace reads as a scheme, as in mppx.
    assume(all("payment" not in expected for _, expected in cases))
    value = ", ".join(f"Payment{space}{written}" for written, _ in cases)
    slices = split_payment_challenges(value)
    assert len(slices) == len(cases)
    for text, (_, expected) in zip(slices, cases, strict=True):
        assert parse_auth_params(text.removeprefix("Payment").strip(" \t")) == expected


def scheme_starts_by_character(value: str) -> list[tuple[int, int]]:
    """payment_scheme_starts as a plain character loop."""
    starts: list[tuple[int, int]] = []
    quoted = escaped = False
    for index, character in enumerate(value):
        if quoted:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == '"':
                quoted = False
        elif character == '"':
            quoted = True
        elif (
            value[index : index + 7].lower() == "payment" and value[index + 7 : index + 8].isspace()
        ):
            before = value[:index].rstrip()
            if not before or before[-1] == ",":
                starts.append((len(before), index))
    return starts


SCHEME_PIECES = st.sampled_from(
    ["Payment ", "PAYMENT\t", "payment", "pay", "p", "P", "a", "x", "=", ",", " ", "\n"]
    + ['"', '""', "\\", "\u00a0"]
)


@FUZZ
@given(st.lists(SCHEME_PIECES, max_size=20).map("".join))
def test_scheme_starts_match_a_character_loop(value: str) -> None:
    assert payment_scheme_starts(value) == scheme_starts_by_character(value)


@pytest.mark.parametrize("piece", ['""', '"x",', 'p"",', '"\\"",'])
def test_scheme_scan_does_no_python_work_per_quoted_string(piece: str) -> None:
    value = piece * 10_000
    assert payment_scheme_starts(value) == []
    assert payment_scheme_starts(value + ",Payment a=b") == [(len(value) + 1, len(value) + 1)]
    assert sum(1 for _ in _SCHEME_SCAN_RE.finditer(value)) <= 2


ALPHABET = st.sampled_from(list(TCHARS[:6]) + list(' \t,="\\\r\n\x0b\u00a0u0') + ["Payment ", "é"])


@FUZZ
@given(st.lists(ALPHABET, max_size=60).map("".join))
def test_arbitrary_input_parses_or_raises_parse_error(text: str) -> None:
    try:
        params = parse_auth_params(text)
    except ParseError:
        return
    assert all(name and name == name.lower() and set(name) <= set(TCHARS) for name in params)


def test_input_over_the_size_limit_is_rejected() -> None:
    limit = "," * (MAX_AUTHORIZATION_SIZE - 3) + "a=b"
    assert parse_auth_params(limit) == {"a": "b"}
    with pytest.raises(ParseError, match="maximum size"):
        parse_auth_params(limit + " ")
