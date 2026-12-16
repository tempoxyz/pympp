"""Tests for header parsing and formatting."""

import base64
import json
import re
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone

import pytest

from mpp import Challenge, ChallengeEcho, Credential, Receipt, _parsing
from mpp._parsing import (
    MAX_AUTHORIZATION_SIZE,
    MAX_HEADER_PAYLOAD_SIZE,
    ParseError,
    _unescape_quoted_text,
    is_legacy_unicode_escaped,
    parse_formatted_description,
    parse_received_authorization,
)
from mpp.errors import LegacyUnicodeEscapedChallengeError
from mpp.server.verify import _extract_payment_scheme
from tests import make_credential

# The spec grammar is payment-method-id = 1*LOWERALPHA: lowercase a-z only.
INVALID_PAYMENT_METHOD_IDS = (
    "Tempo",
    "TEMPO",
    "tempo.pay",
    "2tempo",
    "-tempo",
    "tempo pay",
    "tempo2",
    "tempo-pay",
    "tempo_pay",
    "vendor:method",
    "x402",
    "a1:b_2-c",
)


def _b64_json(data: Mapping[str, object]) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


class TestChallenge:
    def test_roundtrip(self) -> None:
        """Challenge should survive roundtrip through header format."""
        challenge = Challenge(
            id="test-id-123",
            method="tempo",
            intent="charge",
            request={"amount": "1000", "currency": "0x123", "recipient": "0x456"},
        )

        header = challenge.to_www_authenticate("api.example.com")
        parsed = Challenge.from_www_authenticate(header)

        assert parsed.id == challenge.id
        assert parsed.method == challenge.method
        assert parsed.intent == challenge.intent
        assert parsed.request == challenge.request

    def test_parse_valid_header(self) -> None:
        """Should parse a valid WWW-Authenticate header."""
        # request = {} -> base64url = "e30"
        header = (
            'Payment id="test", realm="api.example.com", '
            'method="tempo", intent="charge", request="e30"'
        )
        challenge = Challenge.from_www_authenticate(header)

        assert challenge.id == "test"
        assert challenge.method == "tempo"
        assert challenge.intent == "charge"

    def test_parse_invalid_scheme(self) -> None:
        """Should reject non-Payment schemes."""
        with pytest.raises(ParseError):
            Challenge.from_www_authenticate('Bearer realm="api.example.com"')

    def test_parse_missing_realm(self) -> None:
        """Should reject headers without realm."""
        header = 'Payment id="test", method="tempo", intent="charge", request="e30"'
        with pytest.raises(ParseError, match="Missing 'realm' field"):
            Challenge.from_www_authenticate(header)

    def test_empty_realm_roundtrips(self) -> None:
        """Like mppx and mpp-rs, realm="" is a valid value, kept as received."""
        header = 'Payment id="test", realm="", method="tempo", intent="charge", request="e30"'
        assert Challenge.from_www_authenticate(header).realm == ""

        challenge = Challenge(id="test", method="tempo", intent="charge", request={})
        assert Challenge.from_www_authenticate(challenge.to_www_authenticate("")).realm == ""

    @pytest.mark.parametrize(
        "header",
        [
            'Basic realm="x", Payment id="x", realm="api.example.com", method="tempo", '
            'intent="charge", request="e30"',
            'Payment id="x", realm="api.example.com", method="tempo", intent="charge", '
            'request="e30", Bearer realm="y"',
            'Bearer error_description="Payment id=\\"y\\"", Payment id="x", '
            'realm="api.example.com", method="tempo", intent="charge", request="e30", Basic',
            'Payment id="x", realm="api.example.com", method="tempo", intent="charge", '
            'request="e30", Payment id="y", realm="other.example.com", method="stripe", '
            'intent="charge", request="e30"',
        ],
        ids=["scheme-before", "scheme-after", "quoted-decoy", "first-of-several"],
    )
    def test_parse_finds_payment_among_challenges(self, header: str) -> None:
        """Like mppx, the first Payment challenge in the value is read (RFC 9110 §11.6.1)."""
        challenge = Challenge.from_www_authenticate(header)

        assert (challenge.id, challenge.realm, challenge.method) == (
            "x",
            "api.example.com",
            "tempo",
        )

    @pytest.mark.parametrize(
        "header",
        [
            'Basic realm="x"',
            'Bearer error_description="Payment id=\\"x\\""',
            'Basic Payment id="x", realm="r", method="tempo", intent="charge", request="e30"',
            'Paymentx id="x", realm="r", method="tempo", intent="charge", request="e30"',
        ],
    )
    def test_parse_rejects_value_without_payment_challenge(self, header: str) -> None:
        with pytest.raises(ParseError, match="Expected 'Payment' authentication scheme"):
            Challenge.from_www_authenticate(header)

    def test_parse_invalid_base64(self) -> None:
        """Should reject invalid base64 in request field."""
        header = (
            'Payment id="test", realm="test", method="tempo", '
            'intent="charge", request="!!!invalid!!!"'
        )
        with pytest.raises(ParseError):
            Challenge.from_www_authenticate(header)

    @pytest.mark.parametrize("request_b64", ["e3....0", "e30....", "e3!!!!0", "e3 0", "e3==0"])
    def test_parse_rejects_non_base64url_request(self, request_b64: str) -> None:
        header = (
            'Payment id="test", realm="test", method="tempo", '
            f'intent="charge", request="{request_b64}"'
        )
        with pytest.raises(ParseError, match="Invalid base64"):
            Challenge.from_www_authenticate(header)

    def test_parse_non_dict_json(self) -> None:
        """Should reject JSON that decodes to non-dict in request field."""
        import base64

        # base64 of JSON array []
        b64_array = base64.urlsafe_b64encode(b"[]").decode().rstrip("=")
        header = (
            f'Payment id="test", realm="test", method="tempo", '
            f'intent="charge", request="{b64_array}"'
        )
        with pytest.raises(ParseError, match="Expected JSON object"):
            Challenge.from_www_authenticate(header)

    def test_parse_missing_fields(self) -> None:
        """Should reject challenges missing required fields."""
        # Missing method field
        header = 'Payment id="test", realm="test", intent="charge", request="e30"'
        with pytest.raises(ParseError, match="Missing 'method' field"):
            Challenge.from_www_authenticate(header)

    @pytest.mark.parametrize("method", INVALID_PAYMENT_METHOD_IDS)
    def test_parse_rejects_invalid_method_id(self, method: str) -> None:
        header = (
            f'Payment id="test", realm="api.example.com", method="{method}", '
            'intent="charge", request="e30"'
        )

        with pytest.raises(ParseError, match="Invalid payment method id"):
            Challenge.from_www_authenticate(header)

    @pytest.mark.parametrize("method", INVALID_PAYMENT_METHOD_IDS)
    def test_format_rejects_invalid_method_id(self, method: str) -> None:
        challenge = Challenge(id="test", method=method, intent="charge", request={})

        with pytest.raises(ParseError, match="Invalid payment method id"):
            challenge.to_www_authenticate("api.example.com")

    @pytest.mark.parametrize("method", ["tempo", "stripe", "evm", "custompay"])
    def test_lowercase_method_id_roundtrips(self, method: str) -> None:
        challenge = Challenge(id="test", method=method, intent="charge", request={})

        header = challenge.to_www_authenticate("api.example.com")

        assert Challenge.from_www_authenticate(header).method == method

    @pytest.mark.parametrize(
        "header",
        [
            'Payment id="test", @@@, realm="api.example.com", method="tempo", '
            'intent="charge", request="e30"',
            'Payment id="test", ="x", realm="api.example.com", method="tempo", '
            'intent="charge", request="e30"',
            'Payment id="test", realm="api.example.com", method="tempo", '
            'intent="charge", request="e30", description="unterminated',
            'Payment id="test", method="tempo", intent="charge", request="e30", '
            'realm="Example API\\"',
            'Payment id="test", realm="p"ay.example.com, method="tempo", '
            'intent="charge", request="e30"',
            'Payment id="test", method="tempo", intent="charge", request="e30", '
            'realm="p"ay.example.com:8443"',
            'Payment method="tempo" realm="api.example.com" intent="charge" '
            'request="e30" id="test"',
            'Payment id=test realm="api.example.com", method="tempo", '
            'intent="charge", request="e30"',
            'Payment id="test", realm=api example, method="tempo", intent="charge", request="e30"',
            'Payment id="a", realm=api/v1, method="tempo", intent="charge", request="e30"',
            'Payment id="a", realm=, method="tempo", intent="charge", request="e30"',
        ],
        ids=[
            "junk",
            "missing-name",
            "unterminated",
            "trailing-backslash",
            "text-after-quote",
            "text-after-final-quote",
            "whitespace-separated",
            "whitespace-after-token",
            "whitespace-in-token",
            "non-token-character",
            "empty-token",
        ],
    )
    def test_parse_rejects_malformed_auth_params(self, header: str) -> None:
        """A position that cannot begin an auth-param fails parsing, and auth-params
        must be separated by OWS "," OWS."""
        with pytest.raises(ParseError):
            Challenge.from_www_authenticate(header)

    def test_parse_accepts_whitespace_around_separators(self) -> None:
        header = (
            'Payment id="test" ,realm=api.example.com ,  method=tempo\t,'
            'intent="charge",,request="e30"  '
        )

        challenge = Challenge.from_www_authenticate(header)
        assert (challenge.id, challenge.realm, challenge.method, challenge.intent) == (
            "test",
            "api.example.com",
            "tempo",
            "charge",
        )

    @pytest.mark.parametrize(
        "header",
        [
            'Payment\tid="a", realm="api", method="tempo", intent="charge", request="e30"',
            'Payment \tid="a", realm="api", method="tempo", intent="charge", request="e30"',
            'Payment \u00a0\tid="a", realm="api", method="tempo", intent="charge", request="e30"',
            'Payment id="a", realm="api", method="tempo", intent="charge", request="e30", '
            'description="a\x01b"',
            'Payment id="a", realm="api", method="tempo", intent="charge", request="e30", '
            'description="a\\\x7fb"',
            'Payment id="a", realm="api", method="tempo", intent="charge", request="e30", '
            'description="a\nb"',
        ],
        ids=[
            "tab-separator",
            "tab-after-space",
            "nbsp-after-space",
            "control",
            "escaped-delete",
            "line-feed",
        ],
    )
    def test_parse_rejects_challenge_grammar_violations(self, header: str) -> None:
        """A tab cannot separate the scheme from its auth-params, and a quoted
        value cannot hold a control character other than HTAB, as in mppx."""
        with pytest.raises(ParseError):
            Challenge.from_www_authenticate(header)

    @pytest.mark.parametrize(
        "header",
        [
            'Payment \t, id="a", realm="api", method="tempo", intent="charge", request="e30"',
            'Payment id="a", realm="api", method="tempo", intent="charge", request="e30", '
            'description="a\tb"',
        ],
        ids=["tab-before-empty-element", "quoted-tab"],
    )
    def test_parse_accepts_tabs_the_grammar_allows(self, header: str) -> None:
        assert Challenge.from_www_authenticate(header).id == "a"

    def test_format_rejects_control_characters(self) -> None:
        challenge = Challenge.from_www_authenticate(
            'Payment id="a", realm="api", method="tempo", intent="charge", request="e30"'
        )
        with pytest.raises(ParseError):
            replace(challenge, description="a\x01b").to_www_authenticate("api")

    @pytest.mark.parametrize(
        "header",
        [
            'Payment id="a", realm="api", method="tempo", intent="charge", request="e30", '
            'Basic realm="x"',
            "Payment id=a, realm=api, method=tempo, intent=charge, request=e30, Bearer token68==",
        ],
    )
    def test_parse_reads_payment_beside_other_schemes(self, header: str) -> None:
        challenge = Challenge.from_www_authenticate(header)
        assert (challenge.id, challenge.realm) == ("a", "api")

    def test_parse_stops_at_next_auth_scheme(self) -> None:
        header = (
            'Payment id="test", realm="api.example.com", method="tempo", '
            'intent="charge", request="e30", Bearer realm="other"'
        )

        challenge = Challenge.from_www_authenticate(header)
        assert challenge.realm == "api.example.com"

    @pytest.mark.parametrize("digest", ["md5=abc", "SHA-256=abc", "abc"])
    def test_parse_rejects_invalid_digest(self, digest: str) -> None:
        header = (
            'Payment id="test", realm="api.example.com", method="tempo", '
            f'intent="charge", request="e30", digest="{digest}"'
        )

        with pytest.raises(ParseError, match="Invalid digest format"):
            Challenge.from_www_authenticate(header)

    @pytest.mark.parametrize(
        "expires",
        ["not-a-date", "2026-01-01", "2026-01-01T00:00:00", "2026-01-01 00:00:00Z", "1767225600"],
    )
    def test_parse_rejects_invalid_expires(self, expires: str) -> None:
        header = (
            'Payment id="test", realm="api.example.com", method="tempo", '
            f'intent="charge", request="e30", expires="{expires}"'
        )

        with pytest.raises(ParseError, match="Invalid expires format"):
            Challenge.from_www_authenticate(header)

    @pytest.mark.parametrize("expires", ["not-a-date", "2026-01-01T00:00:00", "1767225600"])
    def test_create_rejects_expires_the_parser_refuses(self, expires: str) -> None:
        with pytest.raises(ValueError, match="Invalid expires format"):
            Challenge.create(
                secret_key="secret",
                realm="api.example.com",
                method="tempo",
                intent="charge",
                request={},
                expires=expires,
            )

    @pytest.mark.parametrize(
        "expires", ["2026-01-01T00:00:00Z", "2026-01-01T00:00:00.123Z", "2026-01-01T00:00:00+02:00"]
    )
    def test_parse_accepts_rfc3339_expires(self, expires: str) -> None:
        header = (
            'Payment id="test", realm="api.example.com", method="tempo", '
            f'intent="charge", request="e30", expires="{expires}", digest="sha-256=abc"'
        )

        challenge = Challenge.from_www_authenticate(header)
        assert challenge.expires == expires
        assert challenge.digest == "sha-256=abc"

    def test_roundtrip_with_optional_fields(self) -> None:
        """Challenge with optional fields should survive roundtrip."""
        challenge = Challenge(
            id="test-id-123",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
            expires="2025-01-15T12:00:00Z",
            digest="sha-256=:abc123:",
            description="Pay for API access",
        )

        header = challenge.to_www_authenticate("api.example.com")
        parsed = Challenge.from_www_authenticate(header)

        assert parsed.id == challenge.id
        assert parsed.method == challenge.method
        assert parsed.intent == challenge.intent
        assert parsed.request == challenge.request
        assert parsed.expires == challenge.expires
        assert parsed.digest == challenge.digest
        assert parsed.description == challenge.description

    def test_roundtrip_with_opaque(self) -> None:
        challenge = Challenge(
            id="test-id-opaque",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
            opaque={"pi": "pi_123"},
        )

        header = challenge.to_www_authenticate("api.example.com")
        parsed = Challenge.from_www_authenticate(header)

        assert parsed.opaque == {"pi": "pi_123"}

    def test_parse_duplicate_param_raises(self) -> None:
        header = (
            'Payment id="test", realm="api.example.com", method="tempo", '
            'intent="charge", intent="session", request="e30"'
        )
        with pytest.raises(ParseError, match="Duplicate parameter: intent"):
            Challenge.from_www_authenticate(header)

    @pytest.mark.parametrize(
        "rename",
        [str.upper, lambda name: name[0].upper() + name[1:]],
        ids=["uppercase", "mixed-case"],
    )
    def test_parse_case_insensitive_param_names(self, rename) -> None:
        header = Challenge(
            id="test-id-123",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
        ).to_www_authenticate("api.example.com")
        renamed = re.sub(
            r"\b(id|realm|method|intent|request)=",
            lambda match: f"{rename(match.group(1))}=",
            header,
        )
        assert renamed != header

        assert Challenge.from_www_authenticate(renamed) == Challenge.from_www_authenticate(header)

    def test_parse_case_insensitive_duplicate_param_raises(self) -> None:
        header = (
            'Payment id="a", realm="api", method="tempo", intent="charge", request="e30", ID="b"'
        )
        with pytest.raises(ParseError, match="Duplicate parameter: id"):
            Challenge.from_www_authenticate(header)

    def test_parse_request_too_large(self) -> None:
        oversized = "a" * (MAX_HEADER_PAYLOAD_SIZE + 1)
        header = (
            'Payment id="test", realm="api.example.com", method="tempo", '
            f'intent="charge", request="{oversized}"'
        )
        with pytest.raises(ParseError, match="Header payload exceeds maximum size"):
            Challenge.from_www_authenticate(header)

    def test_parse_invalid_opaque_base64(self) -> None:
        header = (
            'Payment id="test", realm="api.example.com", method="tempo", '
            'intent="charge", request="e30", opaque="not!valid!base64"'
        )
        with pytest.raises(ParseError, match="Invalid base64 or JSON encoding"):
            Challenge.from_www_authenticate(header)

    def test_format_rejects_crlf_in_description(self) -> None:
        challenge = Challenge(
            id="test-id-123",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
            description="bad\nvalue",
        )

        with pytest.raises(ParseError, match="invalid CRLF"):
            challenge.to_www_authenticate("api.example.com")

    @pytest.mark.parametrize(
        ("escaped", "expected"),
        [
            (r"em dash \u2014 and coffee \u2615", "em dash u2014 and coffee u2615"),
            (r"grinning \ud83d\ude00 face", "grinning ud83dude00 face"),
            ("café naïve", "café naïve"),
            (r"lone \ud83d here", "lone ud83d here"),
            (r"lone \ude00 here", "lone ude00 here"),
            (r"not an escape \\u2014", r"not an escape \u2014"),
            (r"short \u12 tail", "short u12 tail"),
        ],
    )
    def test_parse_unicode_quoted_strings(self, escaped: str, expected: str) -> None:
        header = (
            f'Payment id="test", realm="api.example.com", method="tempo", '
            f'intent="charge", request="e30", description="{escaped}"'
        )

        assert Challenge.from_www_authenticate(header).description == expected

    def test_format_unicode_quoted_strings_as_utf16_escapes(self) -> None:
        challenge = Challenge(
            id="test",
            method="tempo",
            intent="charge",
            request={},
            description="Payment — coffee ☕ 😀",
        )

        header = challenge.to_www_authenticate("api.example.com")

        assert 'description="Payment \\u2014 coffee \\u2615 \\ud83d\\ude00"' in header
        # Quoted-pair semantics: the escapes are not decoded on parse.
        assert (
            Challenge.from_www_authenticate(header).description
            == "Payment u2014 coffee u2615 ud83dude00"
        )

    def test_unicode_escape_in_realm_is_a_quoted_pair(self) -> None:
        header = (
            'Payment id="ch_unicode_realm", realm="merchant\\u2014api.example.com", '
            'method="tempo", intent="charge", request="e30"'
        )

        assert Challenge.from_www_authenticate(header).realm == "merchantu2014api.example.com"

    @pytest.mark.parametrize(
        ("params", "legacy"),
        [
            ('realm="caf\\u00e9.example.com"', True),
            ('realm="merchant\\u2014api.example.com"', True),
            ('realm="caf\\u00E9.example.com"', True),
            ('realm="api.example.com", digest="sha-256=\\u00e9"', True),
            # Only parameters the challenge ID binds count, as in mppx.
            ('realm="api.example.com", ext="\\u00e9"', False),
            ('realm="say \\"hi\\" \\\\ api.example.com"', False),
            # An escaped backslash followed by u00e9 is a literal backslash, not an escape.
            ('realm="caf\\\\u00e9.example.com"', False),
            ('realm="caf\\u00g9.example.com"', False),
            ('realm="caf\\u00e"', False),
            ('realm="api.example.com", description="caf\\u00e9 \\u2014"', False),
        ],
    )
    def test_flags_legacy_unicode_escapes_in_bound_params(self, params: str, legacy: bool) -> None:
        header = f'Payment id="x", {params}, method="tempo", intent="charge", request="e30"'

        challenge = Challenge.from_www_authenticate(header)

        assert is_legacy_unicode_escaped(challenge) is legacy

    def test_legacy_flag_is_not_part_of_the_challenge(self) -> None:
        header = (
            'Payment id="x", realm="caf\\u00e9.example.com", method="tempo", '
            'intent="charge", request="e30"'
        )
        legacy = Challenge.from_www_authenticate(header)
        plain = replace(legacy, _legacy_unicode_escape=False)

        assert is_legacy_unicode_escaped(legacy)
        assert not is_legacy_unicode_escaped(plain)
        assert legacy.realm == "cafu00e9.example.com"
        assert legacy == plain
        assert "legacy" not in repr(legacy)
        # Re-serializing a flagged challenge would hide the misread value.
        with pytest.raises(LegacyUnicodeEscapedChallengeError):
            legacy.to_www_authenticate(legacy.realm)
        assert plain.to_www_authenticate(plain.realm)
        assert legacy.to_echo() == plain.to_echo()

    @pytest.mark.parametrize("field", ["id", "realm", "intent", "digest"])
    def test_format_rejects_non_latin1_in_bound_params(self, field: str) -> None:
        values = {"id": "test", "realm": "api.example.com", "intent": "charge", "digest": None}
        values[field] = "merchant—api"
        challenge = Challenge(
            id=values["id"],
            method="tempo",
            intent=values["intent"],
            request={},
            digest=values["digest"],
        )

        with pytest.raises(ParseError, match="outside Latin-1"):
            challenge.to_www_authenticate(values["realm"])

    def test_format_keeps_latin1_in_realm(self) -> None:
        challenge = Challenge(id="test", method="tempo", intent="charge", request={})

        header = challenge.to_www_authenticate("café.example.com")

        assert Challenge.from_www_authenticate(header).realm == "café.example.com"

    def test_www_authenticate_roundtrip_preserves_credential_header(self) -> None:
        challenge = Challenge.create(
            secret_key="test-secret",
            realm="api.example.com",
            method="tempo",
            intent="charge",
            request={"amount": "1000000"},
            header="Payment-Authorization",
        )
        header = challenge.to_www_authenticate("api.example.com")
        parsed = Challenge.from_www_authenticate(header)

        assert 'header="Payment-Authorization"' in header
        assert parsed.header == "Payment-Authorization"
        assert parsed.credential_header == "Payment-Authorization"
        assert parsed.verify("test-secret", "api.example.com")

    def test_www_authenticate_omits_default_authorization_header(self) -> None:
        challenge = Challenge.create(
            secret_key="test-secret",
            realm="api.example.com",
            method="tempo",
            intent="charge",
            request={"amount": "1000000"},
            header="authorization",
        )
        header = challenge.to_www_authenticate("api.example.com")

        assert "header=" not in header
        assert challenge.header is None

    @pytest.mark.parametrize(
        ("header_param", "expected"),
        [
            (None, None),
            ('header="Payment-Authorization"', "Payment-Authorization"),
            ('header="payment-authorization"', "payment-authorization"),
            ('header="PAYMENT-AUTHORIZATION"', "PAYMENT-AUTHORIZATION"),
            ('header="Authorization"', ParseError),
            ('header=""', ParseError),
            ('header="X-Payment"', ParseError),
            ('header="not a header"', ParseError),
        ],
    )
    def test_parse_www_authenticate_credential_header(
        self, header_param: str | None, expected: str | type[ParseError] | None
    ) -> None:
        """A received challenge may only omit header or select Payment-Authorization."""
        request_b64 = _b64_json({"amount": "1000000"})
        header = (
            'Payment id="abc", realm="api.example.com", method="tempo", '
            f'intent="charge", request="{request_b64}"'
        )
        if header_param is not None:
            header += f", {header_param}"

        if expected is ParseError:
            with pytest.raises(ParseError, match="Unsupported credential header") as info:
                Challenge.from_www_authenticate(header)
            assert "X-Payment" not in str(info.value)
            return
        parsed = Challenge.from_www_authenticate(header)
        # The parsed challenge keeps the issuer's spelling; only the field is canonical.
        assert parsed.header == expected
        field = "Payment-Authorization" if expected else "Authorization"
        assert parsed.credential_header == field
        assert parsed.to_echo().header == expected
        if expected is not None:
            assert f'header="{expected}"' in parsed.to_www_authenticate("api.example.com")
            echoed = Credential(challenge=parsed.to_echo(), payload={}).to_authorization()
            assert Credential.from_authorization(echoed).challenge.header == expected


class TestCredential:
    @pytest.mark.parametrize(
        "description", [None, "", "Test purchase", "Payment for caf\u00e9 \u2615"]
    )
    def test_description_survives_challenge_to_credential(self, description: str | None) -> None:
        challenge = Challenge.create(
            secret_key="test-secret",
            realm="api.example.com",
            method="tempo",
            intent="charge",
            request={"amount": "1000"},
            description=description,
        )
        echo = challenge.to_echo()
        assert echo.description == description

        credential = Credential(challenge=echo, payload={"proof": "synthetic"})
        header = credential.to_authorization()
        encoded = header.removeprefix("Payment ")
        wire = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
        if description is None:
            assert "description" not in wire["challenge"]
        else:
            assert wire["challenge"]["description"] == description
        assert Credential.from_authorization(header).challenge.description == description

        changed = replace(challenge, description="Different display text")
        assert changed.id == challenge.id
        assert changed.verify("test-secret", "api.example.com")

    @pytest.mark.parametrize(
        "description", [None, "", "Test purchase", "Payment for caf\u00e9 \u2615"]
    )
    def test_parse_preserves_credential_description(self, description: str | None) -> None:
        challenge = {
            "id": "test-id",
            "realm": "api.example.com",
            "method": "tempo",
            "intent": "charge",
            "request": "e30",
        }
        if description is not None:
            challenge["description"] = description
        data = {"challenge": challenge, "payload": {"proof": "synthetic"}}

        credential = Credential.from_authorization("Payment " + _b64_json(data))
        assert credential.challenge.description == description
        encoded = credential.to_authorization().removeprefix("Payment ")
        assert json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))) == data

    @pytest.mark.parametrize(
        "description", ["x\ry", "x\ny", "x\r\ny", "x\x00y", "x\x1by", "x\x7fy"]
    )
    def test_rejects_header_unsafe_description(self, description):
        data = {
            "challenge": {
                "id": "test",
                "realm": "api.example.com",
                "method": "tempo",
                "intent": "charge",
                "request": "e30",
                "description": description,
            },
            "payload": {},
        }
        with pytest.raises(ParseError, match="invalid (CRLF|control) characters"):
            Credential.from_authorization("Payment " + _b64_json(data))

    def test_accepts_tab_in_description(self) -> None:
        data = {
            "challenge": {
                "id": "test",
                "realm": "api.example.com",
                "method": "tempo",
                "intent": "charge",
                "request": "e30",
                "description": "a\tb",
            },
            "payload": {},
        }
        credential = Credential.from_authorization("Payment " + _b64_json(data))
        assert credential.challenge.description == "a\tb"

    def test_roundtrip(self) -> None:
        """Credential should survive roundtrip through header format."""
        credential = make_credential(
            challenge_id="test-id-123",
            payload={"hash": "0xabc123"},
            source="did:pkh:eip155:1:0x742d35Cc6634c0532925a3b844bC9e7595F8fE00",
        )

        header = credential.to_authorization()
        parsed = Credential.from_authorization(header)

        assert parsed.challenge.id == credential.challenge.id
        assert parsed.payload == credential.payload
        assert parsed.source == credential.source

    def test_roundtrip_without_source(self) -> None:
        """Credential without source should roundtrip."""
        credential = make_credential(
            challenge_id="test-id",
            payload={"signature": "0x123"},
        )

        header = credential.to_authorization()
        parsed = Credential.from_authorization(header)

        assert parsed.challenge.id == credential.challenge.id
        assert parsed.payload == credential.payload
        assert parsed.source is None

    def test_parse_invalid_scheme(self) -> None:
        """Should reject non-Payment schemes."""
        with pytest.raises(ParseError):
            Credential.from_authorization("Bearer abc123")

    def test_parse_missing_id(self) -> None:
        """Should reject credentials without challenge."""
        header = "Payment eyJwYXlsb2FkIjp7fX0"  # {"payload": {}}
        with pytest.raises(ParseError):
            Credential.from_authorization(header)

    def test_parse_missing_payload(self) -> None:
        data = {
            "challenge": {
                "id": "test-id",
                "realm": "api.example.com",
                "method": "tempo",
                "intent": "charge",
                "request": "e30",
            }
        }
        header = "Payment " + base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip(
            "="
        )
        with pytest.raises(ParseError, match="Credential missing required field: payload"):
            Credential.from_authorization(header)

    def test_parse_challenge_not_object(self) -> None:
        data = {"challenge": "not-an-object", "payload": {}}
        header = "Payment " + base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip(
            "="
        )
        with pytest.raises(ParseError, match="Credential challenge must be an object"):
            Credential.from_authorization(header)

    @pytest.mark.parametrize("payload", [[{"": None}, []], "x", 1, None])
    def test_parse_rejects_non_object_payload(self, payload: object) -> None:
        """mppx's Credential.deserialize requires the payload to be an object."""
        data = {
            "challenge": {
                "id": "0",
                "realm": "api.example.com",
                "method": "a",
                "intent": "a",
                "request": "e30",
            },
            "payload": payload,
        }
        with pytest.raises(ParseError, match="Credential payload must be an object"):
            Credential.from_authorization("Payment " + _b64_json(data))

    @pytest.mark.parametrize("source", [None, {}, {"amount": None}, 1, True])
    def test_parse_rejects_non_string_source(self, source: object) -> None:
        """mppx's Credential.deserialize requires a present source to be a string."""
        data = {
            "challenge": {
                "id": "0",
                "realm": "api.example.com",
                "method": "a",
                "intent": "a",
                "request": "e30",
            },
            "payload": {},
            "source": source,
        }
        with pytest.raises(ParseError, match="Credential source must be a string"):
            Credential.from_authorization("Payment " + _b64_json(data))

    def test_parse_drops_empty_source(self) -> None:
        data = {
            "challenge": {
                "id": "0",
                "realm": "api.example.com",
                "method": "a",
                "intent": "a",
                "request": "e30",
            },
            "payload": {},
            "source": "",
        }
        assert Credential.from_authorization("Payment " + _b64_json(data)).source is None

    def test_format_matches_mppx_key_order(self) -> None:
        """Keys follow mppx's Credential.serialize: request last, payload as given."""
        credential = Credential(
            challenge=ChallengeEcho(
                id="0",
                realm="r",
                method="a",
                intent="a",
                request="eyJhIjoyLCJiIjoxfQ",
                expires="2030-01-01T00:00:00Z",
                digest="sha-256=:x:",
                opaque="e30",
                description="d",
            ),
            payload={"z": 1, "a": 2},
            source="did:x",
        )
        token = credential.to_authorization().removeprefix("Payment ")
        decoded = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)).decode()
        assert decoded == (
            '{"challenge":{"id":"0","realm":"r","method":"a","intent":"a","description":"d",'
            '"digest":"sha-256=:x:","expires":"2030-01-01T00:00:00Z","opaque":"e30",'
            '"request":"eyJhIjoyLCJiIjoxfQ"},"payload":{"z":1,"a":2},"source":"did:x"}'
        )

    def test_format_keeps_object_source_like_mppx(self) -> None:
        """mppx emits any source JavaScript reads as true, an empty object included."""
        credential = Credential(
            challenge=ChallengeEcho(
                id="0", realm="api.example.com", method="a", intent="a", request="e30"
            ),
            payload={},
            source={},  # pyright: ignore[reportArgumentType]
        )
        assert credential.to_authorization() == (
            "Payment eyJjaGFsbGVuZ2UiOnsiaWQiOiIwIiwicmVhbG0iOiJhcGkuZXhhbXBsZS5jb20iLCJtZXRob2Qi"
            "OiJhIiwiaW50ZW50IjoiYSIsInJlcXVlc3QiOiJlMzAifSwicGF5bG9hZCI6e30sInNvdXJjZSI6e319"
        )

    def test_parse_challenge_missing_id(self) -> None:
        data = {
            "challenge": {
                "realm": "api.example.com",
                "method": "tempo",
                "intent": "charge",
                "request": "e30",
            },
            "payload": {},
        }
        header = "Payment " + base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip(
            "="
        )
        with pytest.raises(ParseError, match="Credential challenge missing required field: id"):
            Credential.from_authorization(header)

    @pytest.mark.parametrize("field", ["id", "realm", "method", "intent", "request"])
    @pytest.mark.parametrize("value", [None, 1, True, ["x"], {"x": "y"}, "missing"])
    def test_parse_rejects_missing_or_non_string_echo_fields(
        self, field: str, value: object
    ) -> None:
        """Like mppx's ChallengeEcho schema, required echo fields are strings."""
        challenge: dict[str, object] = {
            "id": "test-id",
            "realm": "api.example.com",
            "method": "tempo",
            "intent": "charge",
            "request": "e30",
        }
        if value == "missing":
            del challenge[field]
        else:
            challenge[field] = value
        header = "Payment " + _b64_json({"challenge": challenge, "payload": {}})

        with pytest.raises(ParseError, match="Credential challenge (missing required )?field"):
            Credential.from_authorization(header)

    @pytest.mark.parametrize("field", ["expires", "digest", "description"])
    @pytest.mark.parametrize("value", [True, False, 0, 1.5, [], ["x"], {}, {"x": "y"}])
    def test_parse_rejects_non_string_optional_echo_fields(self, field: str, value: object) -> None:
        """Like mppx's Challenge schema, optional echo fields are strings when present."""
        challenge: dict[str, object] = {
            "id": "test-id",
            "realm": "api.example.com",
            "method": "tempo",
            "intent": "charge",
            "request": "e30",
            field: value,
        }
        header = "Payment " + _b64_json({"challenge": challenge, "payload": {}})

        with pytest.raises(
            ParseError, match=f"Credential challenge field {field} must be a string"
        ):
            Credential.from_authorization(header)

    @pytest.mark.parametrize("value", [True, 0, 1.5, [], ["x"], {"x": 1}, {"x": None}, {"x": {}}])
    def test_parse_rejects_invalid_opaque_echo(self, value: object) -> None:
        """Like mppx, opaque is a string or a legacy object of strings."""
        challenge: dict[str, object] = {
            "id": "test-id",
            "realm": "api.example.com",
            "method": "tempo",
            "intent": "charge",
            "request": "e30",
            "opaque": value,
        }
        header = "Payment " + _b64_json({"challenge": challenge, "payload": {}})

        with pytest.raises(
            ParseError,
            match="Credential challenge field opaque must be a string or an object of strings",
        ):
            Credential.from_authorization(header)

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ({"pi": "pi_123"}, "eyJwaSI6InBpXzEyMyJ9"),
            ({"z": "1", "a": "2"}, "eyJhIjoiMiIsInoiOiIxIn0"),
            ({}, "e30"),
        ],
    )
    def test_parse_normalizes_legacy_object_opaque(self, value: object, expected: str) -> None:
        """Older mppx clients echoed opaque as an object; mppx normalizes it to base64url."""
        challenge: dict[str, object] = {
            "id": "test-id",
            "realm": "api.example.com",
            "method": "tempo",
            "intent": "charge",
            "request": "e30",
            "opaque": value,
        }
        header = "Payment " + _b64_json({"challenge": challenge, "payload": {}})

        credential = Credential.from_authorization(header)

        assert credential.challenge.opaque == expected
        reparsed = Credential.from_authorization(credential.to_authorization())
        assert reparsed.challenge.opaque == expected

    @pytest.mark.parametrize("field", ["expires", "digest", "description", "opaque"])
    def test_parse_reads_null_optional_echo_field_as_absent(self, field: str) -> None:
        challenge: dict[str, object] = {
            "id": "test-id",
            "realm": "api.example.com",
            "method": "tempo",
            "intent": "charge",
            "request": "e30",
            field: None,
        }
        header = "Payment " + _b64_json({"challenge": challenge, "payload": {}})

        assert getattr(Credential.from_authorization(header).challenge, field) is None

    @pytest.mark.parametrize(
        "mutate",
        [
            lambda token: f'"{token}"',
            lambda token: token[:12] + "...." + token[12:],
            lambda token: token[:12] + "!!!!" + token[12:],
            lambda token: token[:12] + "    " + token[12:],
            lambda token: token[:12] + "++++" + token[12:],
            lambda token: token[:12] + "////" + token[12:],
            lambda token: token[:12] + "====" + token[12:],
        ],
        ids=["quoted", "dots", "bangs", "spaces", "plus", "slash", "inner-padding"],
    )
    def test_parse_rejects_non_base64url_characters(self, mutate) -> None:
        token = make_credential({"k": "v"}).to_authorization().removeprefix("Payment ")

        with pytest.raises(ParseError, match="Invalid base64"):
            Credential.from_authorization("Payment " + mutate(token))

    def test_parse_rejects_trailing_padding(self) -> None:
        token = make_credential({"k": "v"}).to_authorization().removeprefix("Payment ")

        with pytest.raises(ParseError, match="Invalid base64"):
            Credential.from_authorization("Payment " + token + "=" * max(1, -len(token) % 4))

    def test_server_parse_accepts_trailing_padding_with_one_warning(
        self, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(_parsing, "_warned_legacy_credential", False)
        credential = make_credential({"k": "v"})
        token = credential.to_authorization().removeprefix("Payment ")
        padded = "Payment " + token + "=" * max(1, -len(token) % 4)

        with caplog.at_level("WARNING", logger="mpp._parsing"):
            first = parse_received_authorization(padded)
            second = parse_received_authorization(padded)

        assert first == second == Credential.from_authorization("Payment " + token)
        assert [record.getMessage() for record in caplog.records] == [
            "Received a nonstandard Payment Credential. "
            "Use spaces, unpadded base64url and a lowercase method name."
        ]

    def test_server_parse_does_not_warn_for_a_standard_credential(
        self, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(_parsing, "_warned_legacy_credential", False)
        header = make_credential({"k": "v"}).to_authorization()

        with caplog.at_level("WARNING", logger="mpp._parsing"):
            parse_received_authorization(header)

        assert caplog.records == []

    @pytest.mark.parametrize(
        "mutate",
        [
            lambda header: header.replace(" ", "\t", 1),
            lambda header: header[:20] + "+/" + header[20:],
            lambda header: header + "===",
        ],
        ids=["scheme-tab", "standard-alphabet", "over-padded"],
    )
    def test_server_parse_keeps_rejecting_other_encodings(self, mutate) -> None:
        header = make_credential({"k": "v"}).to_authorization()

        with pytest.raises(ParseError):
            parse_received_authorization(mutate(header))

    @pytest.mark.parametrize("method", INVALID_PAYMENT_METHOD_IDS)
    def test_server_parse_rejects_invalid_challenge_method_id(self, method: str) -> None:
        header = "Payment " + _b64_json(
            {
                "challenge": {
                    "id": "test-id",
                    "realm": "api.example.com",
                    "method": method,
                    "intent": "charge",
                    "request": "e30",
                },
                "payload": {},
            }
        )

        with pytest.raises(ParseError, match="Invalid payment method id"):
            parse_received_authorization(header)

    @pytest.mark.parametrize("method", INVALID_PAYMENT_METHOD_IDS)
    def test_parse_rejects_invalid_challenge_method_id(self, method: str) -> None:
        data = {
            "challenge": {
                "id": "test-id",
                "realm": "api.example.com",
                "method": method,
                "intent": "charge",
                "request": "e30",
            },
            "payload": {},
        }
        header = "Payment " + _b64_json(data)

        with pytest.raises(ParseError, match="Invalid payment method id"):
            Credential.from_authorization(header)

    def test_roundtrip_with_optional_challenge_fields(self) -> None:
        credential = Credential(
            challenge=ChallengeEcho(
                id="test-id",
                realm="api.example.com",
                method="tempo",
                intent="charge",
                request="e30",
                digest="sha-256=:abc123:",
                opaque="eyJwaSI6InBpXzEyMyJ9",
            ),
            payload={"hash": "0xabc123"},
            source="did:example:client",
        )

        header = credential.to_authorization()
        parsed = Credential.from_authorization(header)

        assert parsed.challenge.digest == credential.challenge.digest
        assert parsed.challenge.opaque == credential.challenge.opaque

    def test_roundtrip_preserves_header(self) -> None:
        echo = ChallengeEcho(
            id="test-id",
            realm="api.example.com",
            method="tempo",
            intent="charge",
            request="eyJhbW91bnQiOiIxMDAwMDAwIn0",
            header="Payment-Authorization",
        )
        credential = Credential(
            challenge=echo,
            payload={"type": "transaction", "signature": "0xabc"},
        )
        parsed = Credential.from_authorization(credential.to_authorization())

        assert parsed.challenge.header == "Payment-Authorization"


class TestAuthorizationSizeLimit:
    @pytest.mark.parametrize(
        "header",
        [
            "Bearer " + "a" * MAX_AUTHORIZATION_SIZE + ", Payment abc",
            "Basic a," * MAX_AUTHORIZATION_SIZE,
            " " * MAX_AUTHORIZATION_SIZE + "Payment abc",
            "Payment " + "a" * MAX_AUTHORIZATION_SIZE,
        ],
    )
    def test_rejects_oversized_input_before_extraction(self, header: str) -> None:
        assert _extract_payment_scheme(header) is None
        with pytest.raises(ParseError, match="exceeds maximum size"):
            Credential.from_authorization(header)

    def test_accepts_credential_echoing_request_at_the_limit(self) -> None:
        request = _b64_json({"data": "a" * 12276})
        assert len(request) == MAX_HEADER_PAYLOAD_SIZE
        credential = make_credential(payload={"hash": "0x1"}, request=request)

        header = credential.to_authorization()
        assert len(header) > MAX_HEADER_PAYLOAD_SIZE
        assert _extract_payment_scheme(header) == header
        parsed = Credential.from_authorization(header)

        assert parsed.challenge.request == request

    def test_accepts_credential_at_the_limit(self) -> None:
        credential = make_credential(payload={"hash": "0x1"})
        token = credential.to_authorization()[len("Payment ") :]
        raw = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4)).decode()
        padded = raw.ljust((MAX_AUTHORIZATION_SIZE - len("Payment ")) // 4 * 3)
        header = "Payment " + base64.urlsafe_b64encode(padded.encode()).decode().rstrip("=")
        assert len(header) == MAX_AUTHORIZATION_SIZE

        assert _extract_payment_scheme(header) == header
        parsed = Credential.from_authorization(header)

        assert parsed.challenge.id == credential.challenge.id

    def test_skips_a_header_without_payment(self) -> None:
        header = "Bearer " + "x" * (MAX_AUTHORIZATION_SIZE - len("Bearer "))

        assert _extract_payment_scheme(header) is None
        assert _extract_payment_scheme('Bearer a, Basic realm="PAYMENT x"') is None
        assert _extract_payment_scheme("Bearer a, pAyMeNt tok") == "pAyMeNt tok"


class TestReceipt:
    def test_format_naive_timestamp_as_utc(self) -> None:
        receipt = Receipt(
            status="success",
            timestamp=datetime(2026, 1, 1, 12, 30),
            reference="0xabc",
            method="tempo",
        )

        parsed = Receipt.from_payment_receipt(receipt.to_payment_receipt())

        assert parsed.timestamp == datetime(2026, 1, 1, 12, 30, tzinfo=UTC)

    @pytest.mark.parametrize(
        "offset",
        [timedelta(hours=5, minutes=30), timedelta(hours=-3), timedelta(hours=1, seconds=30)],
    )
    def test_format_converts_offsets_to_utc(self, offset: timedelta) -> None:
        timestamp = datetime(2026, 1, 1, 12, 30, tzinfo=timezone(offset))
        receipt = Receipt(status="success", timestamp=timestamp, reference="0xabc", method="tempo")

        header = receipt.to_payment_receipt()
        raw = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))

        assert raw["timestamp"].endswith("Z")
        assert Receipt.from_payment_receipt(header).timestamp == timestamp

    def test_roundtrip(self) -> None:
        """Receipt should survive roundtrip through header format."""
        timestamp = datetime(2024, 1, 20, 12, 0, 0, tzinfo=UTC)
        receipt = Receipt(
            status="success",
            timestamp=timestamp,
            reference="0xabc123def456",
        )

        header = receipt.to_payment_receipt()
        parsed = Receipt.from_payment_receipt(header)

        assert parsed.status == receipt.status
        assert parsed.timestamp == receipt.timestamp
        assert parsed.reference == receipt.reference

    def test_payer_is_not_serialized(self) -> None:
        receipt = Receipt.success("0xabc123", timestamp=datetime(2024, 1, 20, tzinfo=UTC))
        with_payer = replace(receipt, payer="0x" + "aa" * 20)

        assert with_payer.to_payment_receipt() == receipt.to_payment_receipt()
        assert Receipt.from_payment_receipt(with_payer.to_payment_receipt()).payer is None

    def test_success_factory(self) -> None:
        """Receipt.success() should create success receipt with timestamp."""
        receipt = Receipt.success("0xabc123")
        assert receipt.status == "success"
        assert receipt.reference == "0xabc123"
        assert isinstance(receipt.timestamp, datetime)
        assert receipt.timestamp.tzinfo is not None

    @pytest.mark.parametrize("inserted", ["....", "====", "!!!!", "++++", "////", "    "])
    def test_parse_rejects_non_base64url_characters(self, inserted: str) -> None:
        header = Receipt.success("0xabc").to_payment_receipt()

        with pytest.raises(ParseError, match="Invalid base64"):
            Receipt.from_payment_receipt(header[:8] + inserted + header[8:])

    def test_parse_rejects_trailing_padding(self) -> None:
        header = Receipt.success("0xabc").to_payment_receipt()

        with pytest.raises(ParseError, match="Invalid base64"):
            Receipt.from_payment_receipt(header + "=" * max(1, -len(header) % 4))

    def test_parse_invalid_status(self) -> None:
        """Should reject invalid status values."""
        # {"status":"pending","timestamp":"2024-01-20T12:00:00Z","reference":"0x"}
        b64 = (
            "eyJzdGF0dXMiOiJwZW5kaW5nIiwidGltZXN0YW1wIjoiMjAyNC0wMS0yMFQxMjowMDow"
            "MFoiLCJyZWZlcmVuY2UiOiIweCJ9"
        )
        with pytest.raises(ParseError):
            Receipt.from_payment_receipt(b64)

    def test_roundtrip_with_optional_fields(self) -> None:
        timestamp = datetime(2024, 1, 20, 12, 0, 0, tzinfo=UTC)
        receipt = Receipt(
            status="success",
            timestamp=timestamp,
            reference="0xabc123def456",
            method="tempo",
            external_id="order-123",
            extra={"plan": "pro"},
            subscription_id="sub_123",
        )

        header = receipt.to_payment_receipt()
        parsed = Receipt.from_payment_receipt(header)

        assert parsed.method == "tempo"
        assert parsed.external_id == "order-123"
        assert parsed.extra == {"plan": "pro"}
        assert parsed.subscription_id == "sub_123"

    def test_parse_preserves_foreign_subscription_id(self) -> None:
        payload = {
            "status": "success",
            "method": "tempo",
            "timestamp": "2024-01-20T12:00:00Z",
            "reference": "0xabc123def456",
            "subscriptionId": "sub_123",
        }
        header = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")

        parsed = Receipt.from_payment_receipt(header)

        assert parsed.subscription_id == "sub_123"
        roundtripped = Receipt.from_payment_receipt(parsed.to_payment_receipt())
        assert roundtripped.subscription_id == "sub_123"

    def test_roundtrip_preserves_funding_currency(self) -> None:
        receipt = Receipt.success(
            "0xabc", funding_currency="0x20c0000000000000000000000000000000000001"
        )
        header = receipt.to_payment_receipt()
        encoded = json.loads(base64.urlsafe_b64decode(header + "==").decode())
        assert encoded["fundingCurrency"] == "0x20c0000000000000000000000000000000000001"

        parsed = Receipt.from_payment_receipt(header)
        assert parsed.funding_currency == "0x20c0000000000000000000000000000000000001"
        assert parsed.extensions is None
        assert "fundingCurrency" not in json.loads(
            base64.urlsafe_b64decode(Receipt.success("0xabc").to_payment_receipt() + "==").decode()
        )

    def test_funding_currency_from_extensions_is_still_emitted(self) -> None:
        token = "0x20c0000000000000000000000000000000000001"
        receipt = Receipt(
            status="success",
            timestamp=datetime.now(UTC),
            reference="0xabc",
            extensions={"fundingCurrency": token},
        )
        encoded = json.loads(base64.urlsafe_b64decode(receipt.to_payment_receipt() + "==").decode())
        assert encoded["fundingCurrency"] == token
        both = Receipt(
            status="success",
            timestamp=datetime.now(UTC),
            reference="0xabc",
            extensions={"fundingCurrency": "0xother"},
            funding_currency=token,
        )
        encoded = json.loads(base64.urlsafe_b64decode(both.to_payment_receipt() + "==").decode())
        assert encoded["fundingCurrency"] == token

    def test_payer_keeps_its_positional_slot(self) -> None:
        receipt = Receipt(
            "success", datetime.now(UTC), "0xabc", "tempo", None, None, None, None, "0xpayer"
        )
        assert receipt.payer == "0xpayer"
        assert receipt.funding_currency is None

    def test_roundtrip_preserves_method_specific_fields(self) -> None:
        payload = {
            "status": "success",
            "method": "tempo",
            "timestamp": "2024-01-20T12:00:00Z",
            "reference": "0xabc123def456",
            "challengeId": "challenge-123",
            "originTxHash": "0xdeadbeef",
            "destinationNetwork": "eip155:1",
        }
        header = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")

        parsed = Receipt.from_payment_receipt(header)

        assert parsed.extensions == {
            "challengeId": "challenge-123",
            "originTxHash": "0xdeadbeef",
            "destinationNetwork": "eip155:1",
        }
        roundtripped = Receipt.from_payment_receipt(parsed.to_payment_receipt())
        assert roundtripped.extensions == parsed.extensions

        encoded_payload = json.loads(
            base64.urlsafe_b64decode(parsed.to_payment_receipt() + "==").decode()
        )
        assert encoded_payload["challengeId"] == "challenge-123"
        assert encoded_payload["originTxHash"] == "0xdeadbeef"
        assert encoded_payload["destinationNetwork"] == "eip155:1"

    def test_parse_invalid_timestamp(self) -> None:
        payload = {
            "status": "success",
            "timestamp": "not-a-timestamp",
            "reference": "0xabc",
            "method": "tempo",
        }
        b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
        with pytest.raises(ParseError, match="Invalid timestamp format"):
            Receipt.from_payment_receipt(b64)

    @pytest.mark.parametrize(
        "timestamp",
        [
            "2026-01-01T00:00:00",
            "2026-01-01",
            "2026-01-01 00:00:00Z",
            "20260101T000000Z",
            1767225600,
        ],
    )
    def test_parse_rejects_noncanonical_timestamp(self, timestamp: object) -> None:
        """Like mppx, the timestamp must be an RFC 3339 string with a timezone."""
        payload = {
            "status": "success",
            "timestamp": timestamp,
            "reference": "0xabc",
            "method": "tempo",
        }
        with pytest.raises(ParseError, match="Invalid timestamp format"):
            Receipt.from_payment_receipt(_b64_json(payload))

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("reference", 123),
            ("method", ["tempo"]),
            ("externalId", 42),
            ("externalId", None),
            ("subscriptionId", True),
            ("fundingCurrency", {"token": "0x"}),
        ],
    )
    def test_parse_rejects_non_string_base_fields(self, field: str, value: object) -> None:
        """Like mppx, base fields are not coerced to strings."""
        payload = {
            "status": "success",
            "timestamp": "2026-01-01T00:00:00Z",
            "reference": "0xabc",
            "method": "tempo",
            field: value,
        }
        with pytest.raises(ParseError, match=f"Receipt field {field} must be a string"):
            Receipt.from_payment_receipt(_b64_json(payload))

    @pytest.mark.parametrize("timestamp", ["2026-01-01T00:00:00Z", "2026-01-01T00:00:00.5+02:00"])
    def test_parse_accepts_rfc3339_timestamp(self, timestamp: str) -> None:
        payload = {
            "status": "success",
            "timestamp": timestamp,
            "reference": "0xabc",
            "method": "tempo",
        }
        parsed = Receipt.from_payment_receipt(_b64_json(payload))
        assert parsed.timestamp.tzinfo is not None

    @pytest.mark.parametrize("method", INVALID_PAYMENT_METHOD_IDS)
    def test_parse_rejects_invalid_method_id(self, method: str) -> None:
        payload = {
            "status": "success",
            "timestamp": "2024-01-20T12:00:00Z",
            "reference": "0xabc",
            "method": method,
        }
        b64 = _b64_json(payload)

        with pytest.raises(ParseError, match="Invalid payment method id"):
            Receipt.from_payment_receipt(b64)

    @pytest.mark.parametrize("method", INVALID_PAYMENT_METHOD_IDS)
    def test_format_rejects_invalid_method_id(self, method: str) -> None:
        receipt = Receipt(
            status="success",
            timestamp=datetime(2024, 1, 20, 12, 0, tzinfo=UTC),
            reference="0xabc",
            method=method,
        )

        with pytest.raises(ParseError, match="Invalid payment method id"):
            receipt.to_payment_receipt()


@pytest.mark.parametrize("surrogate", ["\ud800", "\udfff"])
@pytest.mark.parametrize("field", ["id", "realm", "intent", "expires", "digest", "opaque"])
def test_rejects_surrogates_in_credential_echo(field: str, surrogate: str) -> None:
    body = {
        "challenge": {
            "id": "id",
            "realm": "test",
            "method": "tempo",
            "intent": "charge",
            "request": {},
        },
        "payload": {},
    }
    body["challenge"][field] = surrogate
    with pytest.raises(ParseError, match="Invalid base64 or JSON encoding"):
        Credential.from_authorization("Payment " + _b64_json(body))


@pytest.mark.parametrize("payload", [{"key": "\ud800"}, {"\udfff": "value"}, ["\ud800"]])
def test_rejects_nested_surrogates(payload: object) -> None:
    from mpp._parsing import _b64_decode

    with pytest.raises(ParseError):
        _b64_decode(_b64_json({"payload": payload}))


def test_accepts_valid_supplementary_unicode() -> None:
    from mpp._parsing import _b64_decode

    assert _b64_decode(_b64_json({"text": "\U0001f600"})) == {"text": "\U0001f600"}


class TestEncodingBoundaries:
    """Exact edges of the base64url JSON and quoted-string codecs."""

    def test_b64_encode_is_sorted_compact_unpadded(self) -> None:
        from mpp._parsing import _b64_encode

        # '{"a":"x","b":1}' is 15 bytes, so standard base64 would pad it.
        assert _b64_encode({"b": 1, "a": "x"}) == "eyJhIjoieCIsImIiOjF9"
        assert _b64_encode({"k": "\u00e9?>"}) == "eyJrIjoiXHUwMGU5Pz4ifQ"

    def test_b64_decode_size_limit_is_inclusive(self) -> None:
        from mpp._parsing import _b64_decode

        payload = _b64_json({"a": "x" * 40})
        assert _b64_decode(payload, max_size=len(payload)) == {"a": "x" * 40}
        with pytest.raises(ParseError, match="exceeds maximum size"):
            _b64_decode(payload, max_size=len(payload) - 1)

    def test_b64_decode_maps_recursion_errors_to_parse_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # json.loads hits the recursion limit on deep nesting only on some
        # Python versions (3.14 parses it), so raise it directly.
        from mpp import _parsing

        def too_deep(*args: object, **kwargs: object) -> object:
            raise RecursionError

        monkeypatch.setattr(_parsing.json, "loads", too_deep)
        with pytest.raises(ParseError, match="Invalid base64 or JSON encoding"):
            _parsing._b64_decode(_b64_json({"a": 1}))

    @pytest.mark.parametrize(
        ("raw", "escaped"),
        [
            ("\u00ff", "\u00ff"),
            ("\u0100", "\\u0100"),
            ("\uffff", "\\uffff"),
            ("\U00010000", "\\ud800\\udc00"),
            ("\U0010ffff", "\\udbff\\udfff"),
        ],
        ids=["latin1-max", "bmp-min", "bmp-max", "astral-min", "astral-max"],
    )
    def test_escape_quoted_text_boundaries(self, raw: str, escaped: str) -> None:
        from mpp._parsing import _escape_quoted_text, _unescape_quoted

        assert _escape_quoted_text(raw) == escaped
        assert _unescape_quoted(escaped) == escaped.replace("\\", "")

    @pytest.mark.parametrize("raw", ["\u0100", "\uffff", "\U00010000", "\U0010ffff"])
    def test_escape_quoted_rejects_non_latin1(self, raw: str) -> None:
        from mpp._parsing import _escape_quoted

        assert _escape_quoted("\u00ff") == "\u00ff"
        with pytest.raises(ParseError, match="outside Latin-1"):
            _escape_quoted(raw)

    @pytest.mark.parametrize(
        ("escaped", "raw"),
        [
            ("\\ud7ff", "ud7ff"),
            ("\\ue000", "ue000"),
            ("\\ud800\\udc00", "ud800udc00"),
            ("\\udbff\\udfff", "udbffudfff"),
            ("\\ud800", "ud800"),
            ("\\udbff", "udbff"),
            ("\\udc00", "udc00"),
            ("\\udfff", "udfff"),
            ("\\ud800\\ud800", "ud800ud800"),
            ("\\ud800\\ue000", "ud800ue000"),
            ("\\udbffx", "udbffx"),
            ("\\ud800\\x", "ud800x"),
            ("\\ud800\\udc0", "ud800udc0"),
            ("\\u12", "u12"),
            ("\\u12g4", "u12g4"),
            ("a\\", "a"),
        ],
        ids=[
            "below-high",
            "above-low",
            "pair-min",
            "pair-max",
            "lone-high-min",
            "lone-high-max",
            "lone-low-min",
            "lone-low-max",
            "high-high",
            "high-then-bmp",
            "high-then-text",
            "high-then-quoted-pair",
            "high-then-short-escape",
            "short-escape",
            "non-hex-escape",
            "trailing-backslash",
        ],
    )
    def test_unescape_quoted_never_decodes_unicode_escapes(self, escaped: str, raw: str) -> None:
        from mpp._parsing import _unescape_quoted

        assert _unescape_quoted(escaped) == raw

    def test_escape_quoted_rejects_a_lone_cr_or_lf(self) -> None:
        from mpp._parsing import _escape_quoted

        for value in ("a\rb", "a\nb"):
            with pytest.raises(ParseError, match="CRLF"):
                _escape_quoted(value)

    def test_unescape_quoted_pairs_only_an_adjacent_escape(self) -> None:
        from mpp._parsing import _unescape_quoted

        assert _unescape_quoted("\\ud800xudc00") == "ud800xudc00"

    def test_unquoted_auth_param_rejects_backslashes(self) -> None:
        from mpp._parsing import _parse_auth_params

        # A backslash is not a tchar: only a quoted-string carries quoted-pairs (mppx).
        with pytest.raises(ParseError, match="Malformed auth-param"):
            _parse_auth_params('a=x\\u0041, b="x\\u0041"')
        assert _parse_auth_params('b="x\\u0041"') == {"b": "xu0041"}

    def test_receipt_timestamp_is_formatted_with_z(self) -> None:
        receipt = Receipt.success("0xabc", timestamp=datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC))
        decoded = json.loads(base64.urlsafe_b64decode(receipt.to_payment_receipt() + "=="))
        assert decoded["timestamp"] == "2026-01-02T03:04:05Z"

    def test_credential_echo_fields_are_required(self) -> None:
        header = "Payment " + _b64_json(
            {"challenge": {"id": "c", "method": "tempo"}, "payload": {}}
        )
        with pytest.raises(ParseError, match="missing required field: realm"):
            Credential.from_authorization(header)

    def test_receipt_extra_must_be_an_object(self) -> None:
        receipt = {
            "status": "success",
            "timestamp": "2026-01-01T00:00:00Z",
            "reference": "0xabc",
            "method": "tempo",
            "extra": ["not", "an", "object"],
        }
        assert Receipt.from_payment_receipt(_b64_json(receipt)).extra is None
        receipt["extra"] = {"k": "v"}
        assert Receipt.from_payment_receipt(_b64_json(receipt)).extra == {"k": "v"}


class TestOpaqueEcho:
    """The credential echoes the issuer's opaque string unchanged (pympp#370)."""

    @staticmethod
    def _header(opaque_json: bytes) -> tuple[str, str]:
        import base64

        raw = base64.urlsafe_b64encode(opaque_json).rstrip(b"=").decode()
        header = (
            'Payment id="abc", realm="api.example.com", method="tempo", intent="charge", '
            f'request="e30", opaque="{raw}"'
        )
        return header, raw

    @pytest.mark.parametrize(
        "opaque_json",
        [
            b'{"route":"/v1/search","plan":"pro"}',
            b'{"plan": "pro", "route": "/v1/search"}',
            b'{"plan":"pro","route":"/v1/search"}',
        ],
    )
    def test_to_echo_and_format_keep_issuer_string(self, opaque_json: bytes) -> None:
        from mpp import Challenge

        header, raw = self._header(opaque_json)
        challenge = Challenge.from_www_authenticate(header)
        assert challenge.opaque == {"plan": "pro", "route": "/v1/search"}
        assert challenge.to_echo().opaque == raw
        assert f'opaque="{raw}"' in challenge.to_www_authenticate("api.example.com")

    def test_non_canonical_opaque_verifies_against_issuer_encoding(self) -> None:
        import base64
        import hashlib
        import hmac

        from mpp import Challenge

        raw = base64.urlsafe_b64encode(b'{"route":"/v1/search","plan":"pro"}').rstrip(b"=")
        hmac_input = f"api.example.com|tempo|charge|e30|||{raw.decode()}"
        mac = hmac.new(b"secret", hmac_input.encode(), hashlib.sha256).digest()
        challenge_id = base64.urlsafe_b64encode(mac).rstrip(b"=").decode()
        header = (
            f'Payment id="{challenge_id}", realm="api.example.com", method="tempo", '
            f'intent="charge", request="e30", opaque="{raw.decode()}"'
        )
        challenge = Challenge.from_www_authenticate(header)
        assert challenge.verify("secret", "api.example.com")

    @pytest.mark.parametrize("suffix", [" ,!@", "!!!!"])
    def test_non_base64url_opaque_is_rejected(self, suffix: str) -> None:
        from mpp import Challenge

        raw = "eyJyb3V0ZSI6Ii92MS9zZWFyY2giLCJwbGFuIjoicHJvIn0"
        header = (
            'Payment id="abc", realm="api.example.com", method="tempo", intent="charge", '
            f'request="e30", opaque="{raw}{suffix}"'
        )
        with pytest.raises(ParseError, match="Invalid base64"):
            Challenge.from_www_authenticate(header)

    def test_undecodable_stored_opaque_falls_back_to_canonical(self) -> None:
        from mpp import Challenge
        from mpp._canonical import canonical_b64url

        challenge = Challenge(
            id="abc",
            method="tempo",
            intent="charge",
            request={},
            opaque={"plan": "pro"},
            _opaque_b64="not-json",
        )
        assert challenge.to_echo().opaque == canonical_b64url({"plan": "pro"})

    @pytest.mark.parametrize(("sent", "changed"), [(1, True), (0, False), (True, 1)])
    def test_bool_int_change_falls_back_to_canonical(self, sent: object, changed: object) -> None:
        import base64
        import json
        from dataclasses import replace

        from mpp import Challenge
        from mpp._canonical import canonical_b64url

        raw = base64.urlsafe_b64encode(json.dumps({"x": sent}).encode()).rstrip(b"=").decode()
        header = (
            'Payment id="abc", realm="api.example.com", method="tempo", intent="charge", '
            f'request="e30", opaque="{raw}"'
        )
        challenge = replace(Challenge.from_www_authenticate(header), opaque={"x": changed})
        assert challenge.to_echo().opaque == canonical_b64url({"x": changed})

    def test_unchanged_large_integer_opaque_is_echoed(self) -> None:
        import base64

        from mpp import Challenge

        raw = (
            base64.urlsafe_b64encode(b'{"value":1267650600228229401496703205376}')
            .rstrip(b"=")
            .decode()
        )
        header = (
            'Payment id="abc", realm="api.example.com", method="tempo", intent="charge", '
            f'request="e30", opaque="{raw}"'
        )
        assert Challenge.from_www_authenticate(header).to_echo().opaque == raw

    @pytest.mark.parametrize("pair", [([1], [True]), ({"a": [0]}, {"a": [False]})])
    def test_nested_bool_int_change_is_detected(self, pair: tuple[object, object]) -> None:
        from mpp import _json_equal

        assert not _json_equal(*pair)

    def test_deeply_nested_opaque_does_not_exhaust_the_stack(self) -> None:
        import base64

        from mpp import Challenge

        nested = b'{"x":' + b"[" * 900 + b"]" * 900 + b"}"
        raw = base64.urlsafe_b64encode(nested).rstrip(b"=").decode()
        header = (
            'Payment id="abc", realm="api.example.com", method="tempo", intent="charge", '
            f'request="e30", opaque="{raw}"'
        )
        assert Challenge.from_www_authenticate(header).to_echo().opaque == raw

    def test_unchanged_nan_opaque_is_echoed(self) -> None:
        import base64

        from mpp import Challenge

        raw = base64.urlsafe_b64encode(b'{"x":NaN}').rstrip(b"=").decode()
        header = (
            'Payment id="abc", realm="api.example.com", method="tempo", intent="charge", '
            f'request="e30", opaque="{raw}"'
        )
        assert Challenge.from_www_authenticate(header).to_echo().opaque == raw

    def test_json_equal_mismatched_shapes(self) -> None:
        from mpp import _json_equal

        assert not _json_equal({"a": 1}, {"b": 1})
        assert not _json_equal([1, 2], [1])
        assert not _json_equal({"a": [1]}, {"a": 1})
        assert not _json_equal({"a": 1}, {"a": 2})
        assert _json_equal({"a": [1, {"b": True}]}, {"a": [1, {"b": True}]})

    def test_changed_opaque_falls_back_to_canonical(self) -> None:
        from dataclasses import replace

        from mpp import Challenge
        from mpp._canonical import canonical_b64url

        header, raw = self._header(b'{"route":"/v1/search","plan":"pro"}')
        challenge = replace(Challenge.from_www_authenticate(header), opaque={"plan": "free"})
        assert challenge.to_echo().opaque == canonical_b64url({"plan": "free"})

    def test_created_challenge_ids_are_unchanged(self) -> None:
        from mpp import Challenge, generate_challenge_id

        challenge = Challenge.create(
            secret_key="secret",
            realm="api.example.com",
            method="tempo",
            intent="charge",
            request={"amount": "1"},
            meta={"route": "/v1/search", "plan": "pro"},
        )
        assert challenge.id == generate_challenge_id(
            secret_key="secret",
            realm="api.example.com",
            method="tempo",
            intent="charge",
            request={"amount": "1"},
            opaque={"plan": "pro", "route": "/v1/search"},
        )
        parsed = Challenge.from_www_authenticate(challenge.to_www_authenticate("api.example.com"))
        assert parsed.verify("secret", "api.example.com")
        assert parsed.to_echo().opaque == challenge.to_echo().opaque


def test_receipt_with_valid_method_rebuilds_only_a_plain_receipt() -> None:
    from mpp._parsing import receipt_with_valid_method

    plain = Receipt.success("ref", method="vendor-v2")
    fixed = receipt_with_valid_method(plain, "vendor")
    assert type(fixed) is Receipt
    assert fixed.method == "vendor"
    assert fixed.reference == "ref"
    assert receipt_with_valid_method(fixed, "other") is fixed


class _UncopyableReceipt(Receipt):
    __slots__ = ()

    def __copy__(self) -> Receipt:
        raise RuntimeError("not copyable")

    def __deepcopy__(self, memo: object) -> Receipt:
        raise RuntimeError("not copyable")


class _StatefulReceipt(Receipt):
    __slots__ = ("note",)

    def __init__(self, reference: str, note: str) -> None:
        Receipt.__init__(
            self,
            status="success",
            timestamp=datetime(2026, 1, 1, tzinfo=UTC),
            reference=reference,
            method="vendor-v2",
            payer="0xabc",
        )
        object.__setattr__(self, "note", note)


def test_receipt_with_valid_method_replaces_invalid_subclasses_with_a_plain_receipt() -> None:
    from mpp._parsing import receipt_with_valid_method

    uncopyable = _UncopyableReceipt(
        status="success",
        timestamp=datetime(2026, 1, 1, tzinfo=UTC),
        reference="ref",
        method="vendor-v2",
    )
    stateful = _StatefulReceipt("ref", "kept")

    for original in (uncopyable, stateful):
        fixed = receipt_with_valid_method(original, "vendor")
        assert type(fixed) is Receipt
        assert fixed.method == "vendor"
        assert fixed.reference == "ref"
        # Every receipt it returns serializes, without the caller's help.
        assert Receipt.from_payment_receipt(fixed.to_payment_receipt()).method == "vendor"
    assert stateful.method == "vendor-v2"
    assert stateful.note == "kept"


def test_receipt_with_valid_method_keeps_a_valid_subclass() -> None:
    from mpp._parsing import receipt_with_valid_method

    valid = _UncopyableReceipt(
        status="success",
        timestamp=datetime(2026, 1, 1, tzinfo=UTC),
        reference="ref",
        method="vendor",
    )
    assert receipt_with_valid_method(valid, "other") is valid


def test_payment_receipt_header_writes_the_fallback_method_without_copying() -> None:
    from mpp._parsing import payment_receipt_header

    for receipt in (
        _UncopyableReceipt(
            status="success",
            timestamp=datetime(2026, 1, 1, tzinfo=UTC),
            reference="ref",
            method="vendor-v2",
            payer="0xabc",
        ),
        _StatefulReceipt("ref", "kept"),
    ):
        parsed = Receipt.from_payment_receipt(payment_receipt_header(receipt, "vendor"))
        assert parsed.method == "vendor"
        assert parsed.reference == "ref"

    with pytest.raises(ParseError, match="Invalid payment method id"):
        payment_receipt_header(_StatefulReceipt("ref", "kept"), "vendor-v2")


def test_payment_receipt_header_keeps_a_valid_subclass_serializer() -> None:
    from mpp._parsing import payment_receipt_header

    class CustomReceipt(Receipt):
        __slots__ = ()

        def to_payment_receipt(self) -> str:
            return "custom"

    receipt = CustomReceipt(
        status="success",
        timestamp=datetime(2026, 1, 1, tzinfo=UTC),
        reference="ref",
        method="vendor",
    )
    assert payment_receipt_header(receipt, "other") == "custom"


@pytest.mark.parametrize("bad", [None, 7, b"tempo"])
def test_receipt_with_valid_method_replaces_non_string_method(bad: object) -> None:
    from mpp._parsing import is_valid_payment_method_id, receipt_with_valid_method

    assert not is_valid_payment_method_id(bad)
    receipt = Receipt(
        status="success",
        timestamp=datetime(2026, 1, 1, tzinfo=UTC),
        reference="ref",
        method=bad,  # type: ignore[arg-type]
    )
    assert receipt_with_valid_method(receipt, "tempo").method == "tempo"


class TestFormattedDescription:
    @pytest.mark.parametrize(
        "description",
        [
            "plain",
            "caf\u00e9 \u2014 \u2615",
            "emoji \U0001f600",
            "back\\slash \\u2014 literal",
            'quote "x"',
        ],
    )
    def test_round_trips_formatted_description(self, description: str) -> None:
        challenge = Challenge(
            id="x",
            method="tempo",
            intent="charge",
            request={"amount": "1"},
            description=description,
        )
        header = challenge.to_www_authenticate("api.example.com")

        assert parse_formatted_description(header) == description

    @pytest.mark.parametrize(
        ("description", "expected"),
        [
            ("lone \ud800 high", "lone \ufffd high"),
            ("lone \udc00 low", "lone \ufffd low"),
            ("high \ud800A then text", "high \ufffdA then text"),
            ("trailing \ud800", "trailing \ufffd"),
            ("two highs \ud800\ud83d\ude00", "two highs \ufffd\U0001f600"),
        ],
    )
    def test_lone_surrogates_decode_to_replacement(self, description: str, expected: str) -> None:
        challenge = Challenge(
            id="x", method="tempo", intent="charge", request={}, description=description
        )
        header = challenge.to_www_authenticate("api.example.com")

        decoded = parse_formatted_description(header)
        assert decoded == expected
        assert decoded is not None
        decoded.encode("utf-8")

    def test_peer_parse_keeps_quoted_pair_semantics(self) -> None:
        challenge = Challenge(
            id="x", method="tempo", intent="charge", request={}, description="a\u2014b"
        )
        header = challenge.to_www_authenticate("api.example.com")

        assert Challenge.from_www_authenticate(header).description == "au2014b"
        assert parse_formatted_description(header) == "a\u2014b"

    def test_missing_description(self) -> None:
        header = 'Payment id="x", realm="r", method="tempo", intent="charge", request="e30"'
        assert parse_formatted_description(header) is None

    def test_rejects_other_scheme(self) -> None:
        with pytest.raises(ParseError):
            parse_formatted_description('Bearer realm="r"')

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("\\u12", "u12"),
            ("\\uzzzz", "uzzzz"),
            ("trailing\\", "trailing"),
            ('\\"', '"'),
        ],
    )
    def test_unescape_text_edge_cases(self, raw: str, expected: str) -> None:
        assert _unescape_quoted_text(raw) == expected


@pytest.mark.parametrize("expires", ["15 January 2025", "2025-01-15T00:00:00", "1736899200"])
def test_format_refuses_a_non_rfc3339_expires(expires: str) -> None:
    challenge = Challenge(id="ch", method="tempo", intent="charge", request={}, expires=expires)
    with pytest.raises(ValueError, match="expires"):
        challenge.to_www_authenticate("api.example.com")


@pytest.mark.parametrize("status", ["failed", "pending", ""])
def test_format_refuses_a_receipt_that_is_not_success(status: str) -> None:
    receipt = Receipt(
        status=status,  # pyright: ignore[reportArgumentType]
        timestamp=datetime(2026, 1, 1, tzinfo=UTC),
        reference="0xabc",
        method="tempo",
    )
    with pytest.raises(ValueError, match="status"):
        receipt.to_payment_receipt()


@pytest.mark.parametrize("method", ["tempo", "not a method id"])
def test_a_settled_receipt_that_is_not_success_is_still_sent(method: str) -> None:
    """After settlement the header carries the method's receipt as returned, as in mppx."""
    from mpp._parsing import payment_receipt_header

    receipt = Receipt(
        status="pending",  # pyright: ignore[reportArgumentType]
        timestamp=datetime(2026, 1, 1, tzinfo=UTC),
        reference="0xabc",
        method=method,
    )
    header = payment_receipt_header(receipt, "tempo")
    decoded = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))
    assert decoded["status"] == "pending"
    assert decoded["method"] == "tempo"


@pytest.mark.parametrize("request_b64", ["eyJhbW91bnQiOiI5In0=", "e3+/fQ", "eyJhbW91bnQiOiI5In0=="])
def test_parse_www_authenticate_rejects_padded_or_standard_base64_request(request_b64: str) -> None:
    header = (
        'Payment id="abc", realm="api.example.com", method="tempo", '
        f'intent="charge", request="{request_b64}"'
    )
    with pytest.raises(ParseError, match="Invalid base64url request encoding"):
        Challenge.from_www_authenticate(header)


class TestAuthParamWhitespace:
    """Only SP and HTAB are OWS in auth-params (RFC 9110), as in mppx."""

    @pytest.mark.parametrize(
        "header",
        [
            "Payment id\u00a0=a, realm=api, method=tempo, intent=charge, request=e30",
            "Payment id=\u00a0a, realm=api, method=tempo, intent=charge, request=e30",
            "Payment id=a,\u2028realm=api, method=tempo, intent=charge, request=e30",
            "Payment id=a\u000b, realm=api, method=tempo, intent=charge, request=e30",
            "Payment id=a,\u000crealm=api, method=tempo, intent=charge, request=e30",
            "Payment\u00a0id=a, realm=api, method=tempo, intent=charge, request=e30",
            "Payment id=a, realm=api, method=tempo, intent=charge, request=e30, opaque\u00a0=e30",
            "Payment id=a, realm=api, method=tempo, intent=charge, request=e30, "
            'expires\u2028="2030-01-01T00:00:00Z"',
            "Payment id=a, realm=api, method=tempo, intent=charge, request=e30\u00a0",
            "Payment id=a, realm=api, method=tempo, intent=charge, request=e30, "
            'expires \u00a0="2030-01-01T00:00:00Z"',
            "Payment id=a, realm=api, method=tempo, intent=charge, request=e30, opaque\t\u00a0=e30",
        ],
    )
    def test_rejects_non_ows_whitespace(self, header: str) -> None:
        with pytest.raises(ParseError):
            Challenge.from_www_authenticate(header)

    @pytest.mark.parametrize(
        "header",
        [
            "Payment id=a, realm=api, method=tempo, intent=charge, request=e30, "
            'Custom.Auth realm="x"',
            "Payment id=a, realm=api, method=tempo, intent=charge, request=e30, My+Scheme abc==",
            "Payment id=a, realm=api, method=tempo, intent=charge, request=e30, X~Auth",
        ],
    )
    def test_ends_payment_params_at_a_later_scheme_with_any_tchar(self, header: str) -> None:
        from mpp._parsing import split_payment_challenges

        assert Challenge.from_www_authenticate(header).request == {}
        assert len(split_payment_challenges(header)) == 1

    @pytest.mark.parametrize(
        "header",
        [
            "Payment id=a, x.vendor=v, realm=api, method=tempo, intent=charge, request=e30",
            'Payment id=a, x~y="z", realm=api, method=tempo, intent=charge, request=e30',
            "Payment id=a, x.vendor =v, realm=api, method=tempo, intent=charge, request=e30",
            "Payment id=a, realm=api, method=tempo, intent=charge, request=e30, ext.v=1",
        ],
    )
    def test_accepts_extension_params_named_with_any_tchar(self, header: str) -> None:
        challenge = Challenge.from_www_authenticate(header)
        assert (challenge.id, challenge.realm) == ("a", "api")

    def test_rejects_a_non_ows_boundary_before_a_payment_challenge(self) -> None:
        from mpp._parsing import split_payment_challenges

        header = (
            'Basic realm="other",\u00a0Payment id=a, realm=api, method=tempo, '
            "intent=charge, request=e30"
        )
        with pytest.raises(ParseError, match="Invalid Payment scheme separator"):
            Challenge.from_www_authenticate(header)
        chunks = split_payment_challenges(header)
        assert len(chunks) == 1
        with pytest.raises(ParseError, match="Invalid Payment scheme separator"):
            Challenge.from_www_authenticate(chunks[0])

    def test_keeps_an_ows_boundary_out_of_the_chunk(self) -> None:
        from mpp._parsing import split_payment_challenges

        header = (
            'Basic realm="other", \tPayment id=a, realm=api, method=tempo, '
            "intent=charge, request=e30"
        )
        chunks = split_payment_challenges(header)
        assert chunks[0].startswith("Payment ")
        assert Challenge.from_www_authenticate(chunks[0]).id == "a"
