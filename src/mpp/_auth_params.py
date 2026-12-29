"""RFC 9110 auth-param tokenizer shared by every Payment header parser.

    challenge     = auth-scheme [ 1*SP ( token68 / #auth-param ) ]
    auth-param    = token BWS "=" BWS ( token / quoted-string )
    quoted-string = DQUOTE *( qdtext / quoted-pair ) DQUOTE

Names and unquoted values are tokens (1*tchar), whitespace around `=` and `,` is OWS (space and
tab only), and a quoted-pair makes a backslash yield the next character. A token68 payload
(the base64url of a Credential or Receipt) is not split here: callers hand it to the stricter
base64url check, since every base64url value is a token68. Each scan is one left-to-right
pass over at most `MAX_AUTHORIZATION_SIZE` characters: linear, with possessive regex repeats.
"""

from __future__ import annotations

import re
from collections.abc import Callable

# A credential echoes its challenge, whose request alone may reach 16 KiB, so Authorization
# values need room to expand during JSON and base64url encoding. Matches mppx.
MAX_AUTHORIZATION_SIZE = 64 * 1024


class ParseError(Exception):
    """Failed to parse a payment header.

    Error messages are sanitized to avoid leaking sensitive credential data.
    """


OWS = frozenset(" \t")  # not other Unicode whitespace
_TOKEN_RE = re.compile(r"[0-9A-Za-z!#$%&'*+.^_" + chr(96) + r"|~-]*")  # 0*tchar
_SEPARATORS_RE = re.compile(r"[ \t,]*")
_OWS_RE = re.compile(r"[ \t]*")
# A quoted string through its closing quote, or to the end when it has none; a backslash
# escapes the next character. Possessive repeats never backtrack, so CPython keeps no
# per-iteration state. The `end` group is empty when the string is unterminated.
QUOTED_STRING_RE = re.compile(r'"[^"\\]*+(?:\\[\s\S]?[^"\\]*+)*+(?P<end>"|\Z)')
_QUOTED_PAIR_RE = re.compile(r"\\([\s\S]?)")
# One quoted-pair per match, so a \\uXXXX is seen only where a pair begins (group `u`). Spelled
# without a possessive repeat around a lookahead, which CPython 3.11.4 matches wrongly.
_UNICODE_ESCAPE_RE = re.compile(r"\\(?:(?P<u>u[0-9a-fA-F]{4})|[\s\S]?)")


def _end(pattern: re.Pattern[str], text: str, index: int) -> int:
    """Where ``pattern``, which always matches, ends when read from ``index``."""
    match = pattern.match(text, index)
    assert match is not None
    return match.end()


def unescape_quoted(text: str) -> str:
    """Unescape quoted-pairs (RFC 9110): a backslash yields the next character.

    A \\uXXXX escape is an ordinary quoted-pair, so it reads as `uXXXX` and
    is never decoded: the realm and other bound values must parse the same way
    in every SDK.
    """
    return _QUOTED_PAIR_RE.sub(r"\1", text)


def has_unicode_escape(raw: str) -> bool:
    """Whether a raw quoted-string value holds a \\uXXXX escape.

    Walks the quoted-pairs, so an escaped backslash followed by `uXXXX` (a literal
    backslash in the value) is not one.
    """
    return any(match.group("u") for match in _UNICODE_ESCAPE_RE.finditer(raw))


def parse_auth_params(
    params_str: str,
    unescape: Callable[[str], str] = unescape_quoted,
    quoted_raw: dict[str, str] | None = None,
) -> dict[str, str]:
    """Parse RFC 9110 auth-params: key="value" or key=token pairs.

    Consumes the input sequentially like mppx's `parseAuthParams`: a position that
    cannot begin an auth-param is rejected rather than skipped, and parsing stops
    at a token without `=`, which begins another auth scheme. Names are lowercased
    (RFC 9110 §11.2). ``unescape`` decodes each quoted value; when ``quoted_raw`` is
    given, it receives each quoted value as written, before unescaping.
    """
    if len(params_str) > MAX_AUTHORIZATION_SIZE:
        raise ParseError("Authentication parameters exceed maximum size")
    params: dict[str, str] = {}
    length = len(params_str)
    index = 0
    while True:
        index = _end(_SEPARATORS_RE, params_str, index)
        if index >= length:
            break

        key_end = _end(_TOKEN_RE, params_str, index)
        key = params_str[index:key_end].lower()
        if not key:
            raise ParseError("Malformed auth-param")

        index = _end(_OWS_RE, params_str, key_end)
        if index >= length or params_str[index] != "=":
            # A token followed by OWS, a comma or the end starts another auth scheme.
            # Anything else, such as non-OWS whitespace before "=", is malformed,
            # including non-OWS whitespace after the OWS run.
            if index < length and params_str[index].isspace():
                raise ParseError("Malformed auth-param")
            if key_end >= length or params_str[key_end] in OWS or params_str[key_end] == ",":
                break
            raise ParseError("Malformed auth-param")
        index = _end(_OWS_RE, params_str, index + 1)

        if params_str.startswith('"', index):
            quoted = QUOTED_STRING_RE.match(params_str, index)
            assert quoted is not None
            if not quoted.group("end"):
                raise ParseError("Unterminated quoted-string")
            raw = params_str[index + 1 : quoted.end() - 1]
            value, index = unescape(raw), quoted.end()
            if quoted_raw is not None:
                quoted_raw[key] = raw
        else:
            # An unquoted value is a token (1*tchar): it ends at the first character that
            # is not a tchar, and an empty one is malformed (mppx).
            value_end = _end(_TOKEN_RE, params_str, index)
            if value_end == index:
                raise ParseError("Malformed auth-param")
            value, index = params_str[index:value_end], value_end

        # Auth-params are separated by OWS "," OWS: anything else after a value,
        # such as text after a closing quote or another auth-param, is malformed.
        index = _end(_OWS_RE, params_str, index)
        if index < length and params_str[index] != ",":
            raise ParseError("Malformed auth-param")

        if key in params:
            raise ParseError(f"Duplicate parameter: {key}")
        params[key] = value
    return params


PAYMENT_SCHEME = "payment"
# The scheme name, case-insensitively. Spelled out rather than with re.IGNORECASE, which makes
# every other character class in a pattern case-fold each character it reads.
_PAYMENT = "".join(f"[{c.upper()}{c}]" for c in PAYMENT_SCHEME)
_QUOTED_TO_END = QUOTED_STRING_RE.pattern.replace("(?P<end>", "(?:")
# Skips to the next scheme name followed by whitespace (group 1), another word starting with
# "pa", or the end. Quoted strings are skipped inside the match, with no Python work for each.
# A scheme never starts inside a word, so words are skipped whole. No lookahead sits inside the
# possessive repeat, which CPython 3.11.4 matches wrongly.
_SCHEME_SCAN_RE = re.compile(
    rf'(?:[^"Pp]++|{_QUOTED_TO_END}|[Pp]++(?:[^Aa"]|{_QUOTED_TO_END}))*+'
    rf'(?:({_PAYMENT})(?=\s)|[Pp][^",\s]*+|\Z)'
)
_TRAILING_SEPARATOR_RE = re.compile(r",[ \t]*\Z")
_EMPTY_ELEMENT_RE = re.compile(r"[ \t]*,")


def payment_scheme_text(header: str) -> str:
    """The auth-params or token68 after the `Payment` scheme of a single-challenge value.

    Strips the surrounding whitespace, as `Authorization: Payment <credential>` is read.
    """
    header = header.strip()
    if not is_payment_member(header):
        raise ParseError("Expected 'Payment' authentication scheme")
    return header[len(PAYMENT_SCHEME) + 1 :].strip()


def is_payment_member(member: str) -> bool:
    """Whether a list member, ignoring surrounding whitespace, begins with `Payment `."""
    return member.strip().lower().startswith("payment ")


def check_payment_scheme_separator(rest: str) -> None:
    """Check the separator after a Payment challenge scheme, as mppx does.

    `challenge = auth-scheme [ 1*SP ( token68 / #auth-param ) ]` (RFC 9110 §11.3),
    so a tab may not separate the scheme from its auth-params. A tab after the
    spaces is OWS only before the comma of an empty list element.
    """
    after_spaces = rest.lstrip(" ")
    if not rest.startswith(" ") or (
        after_spaces[:1].isspace() and not _EMPTY_ELEMENT_RE.match(after_spaces)
    ):
        raise ParseError("Invalid Payment scheme separator")


def payment_scheme_starts(value: str) -> list[tuple[int, int]]:
    """Where each Payment challenge begins in a WWW-Authenticate value, as (gap, index).

    Like mppx's findSchemeStarts: the scheme token, matched case-insensitively and
    followed by whitespace, at the start of the value or after a comma, outside
    quoted-strings. ``index`` is the scheme, and ``gap`` where the whitespace before it begins.
    """
    starts: list[tuple[int, int]] = []
    for match in _SCHEME_SCAN_RE.finditer(value):
        index = gap = match.start(1)
        if index < 0:
            continue
        while gap > 0 and value[gap - 1].isspace():
            gap -= 1
        if gap == 0 or value[gap - 1] == ",":
            starts.append((gap, index))
    return starts


def split_payment_challenges(value: str) -> list[str]:
    """Split a WWW-Authenticate value into its Payment challenges, as mppx does.

    Each challenge runs from its Payment scheme to the next one, without the
    separating comma. Other schemes between them stay in the slice, since
    :func:`parse_auth_params` stops reading auth-params where one begins. The whitespace
    before a scheme stays in the slice only when it holds non-OWS, so parsing rejects it.
    """
    starts = [
        index if all(character in OWS for character in value[gap:index]) else gap
        for gap, index in payment_scheme_starts(value)
    ]
    return [
        _TRAILING_SEPARATOR_RE.sub("", value[start:end])
        for start, end in zip(starts, [*starts[1:], len(value)], strict=False)
    ]


# A list member that is a Payment credential: the scheme, whitespace, then a token68 or
# auth-param, never "=". No nested repetition, so matching keeps no per-character state.
_PAYMENT_MEMBER_RE = re.compile(rf"(?:^|,)\s*{_PAYMENT}\s+[^\s=,]")


def count_payment_credentials(value: str) -> int:
    """Count the comma-separated members of a header value that are Payment credentials.

    A quoted string keeps its commas (a backslash escapes the next character), and an
    unterminated one runs to the end, so a match that starts inside one is not a member.
    Each quoted string is replaced by one quote in a single C-level pass, so the work and
    memory stay linear in the value, whatever the number of quoted strings.
    """
    if _PAYMENT_MEMBER_RE.search(value) is None:
        return 0
    if '"' in value:
        value = QUOTED_STRING_RE.sub('"', value)
    return sum(1 for _ in _PAYMENT_MEMBER_RE.finditer(value))


def extract_payment_scheme(header: str) -> str | None:
    """Extract the Payment scheme from an Authorization header.

    Supports comma-separated multiple schemes per RFC 9110.
    Returns the first full ``Payment ...`` string, or None if not found.
    Headers longer than 64 KiB are rejected before splitting.
    """
    if len(header) > MAX_AUTHORIZATION_SIZE:
        return None
    if not has_payment_name(header):
        return None
    if '"' not in header:
        # No quoted strings, so every comma separates members: find the first Payment member
        # with plain splits and keep the quote-aware regex for values that need it.
        for member in header.split(","):
            if _PAYMENT_MEMBER_START_RE.match(member):
                return member.strip()
        return None
    match = FIRST_PAYMENT_MEMBER_RE.match(header)
    return match.group(1).strip() if match else None


# Characters of a field value lowercased at a time while looking for the scheme name.
_NAME_SCAN_CHUNK = 4096


def has_payment_name(value: str) -> bool:
    """Whether the scheme name appears anywhere in a field value, case-insensitively.

    Lowercases and searches the value a chunk at a time, each one linear C-level pass, and
    stops at the first chunk holding the name, so a long suffix after it is never
    case-converted. An unanchored case-insensitive regex search costs several times more on
    long values that repeat the name's first letters without it (such as
    ``Bearer paymenXpaymenX...``). Chunks overlap by one character less than the name, so a
    name across a chunk boundary is still found.
    """
    step = _NAME_SCAN_CHUNK - (len(PAYMENT_SCHEME) - 1)
    for start in range(0, max(len(value) - len(PAYMENT_SCHEME) + 1, 1), step):
        if PAYMENT_SCHEME in value[start : start + _NAME_SCAN_CHUNK].lower():
            return True
    return False


# A complete quoted string; a backslash escapes the next character.
_QUOTED = r'"[^"\\]*+(?>(?:\\[\s\S][^"\\]*+)*)"'
# The first ``Payment <token>`` member (group 1) of a comma-joined credential field value, read
# member by member from the start, as mppx's ``Credential.paymentSchemes`` reads them: commas
# inside quoted strings (another scheme's auth-params) don't separate members, an auth-param
# named Payment (``Payment = x``) is not one, and a member an unterminated quoted string
# leaves open is unfinished, so neither it nor anything after it is read. Every repeat is
# possessive, so the engine reads each character a bounded number of times, in one C-level
# pass with no Python work per quoted string, and it stops at the first Payment member.
# The start of a ``Payment <token>`` member, as the regex below reads it.
_PAYMENT_MEMBER_START_RE = re.compile(rf"\s*+{_PAYMENT}\s++[^\s=,]")
FIRST_PAYMENT_MEMBER_RE = re.compile(
    rf'(?>(?:(?!\s*+{_PAYMENT}\s++[^\s=,])(?>(?:[^",]++|{_QUOTED})*),)*)'
    rf'\s*+({_PAYMENT}\s++(?=[^\s=,])(?>(?:[^",]++|{_QUOTED})*))(?=,|\Z)'
)
