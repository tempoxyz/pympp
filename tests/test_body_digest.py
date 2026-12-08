"""Tests for body digest computation and verification."""

import json

import pytest

from mpp._body_digest import compute, verify


class TestCompute:
    def test_dict_body(self) -> None:
        """Should compute digest for dict (JSON-serialized with compact separators)."""
        digest = compute({"key": "value"})
        assert digest.startswith("sha-256=")
        assert len(digest) > len("sha-256=")

    def test_str_body(self) -> None:
        """Should compute digest for string body."""
        digest = compute("hello world")
        assert digest.startswith("sha-256=")

    def test_bytes_body(self) -> None:
        """Should compute digest for bytes body."""
        digest = compute(b"raw bytes")
        assert digest.startswith("sha-256=")

    def test_str_and_bytes_equivalent(self) -> None:
        """String and its UTF-8 encoding should produce the same digest."""
        text = "hello world"
        assert compute(text) == compute(text.encode("utf-8"))

    def test_dict_compact_serialization(self) -> None:
        """Dict should be serialized with compact separators (no spaces)."""
        # A dict with spaces in a regular json.dumps would differ
        digest_dict = compute({"a": 1})
        digest_str = compute('{"a":1}')
        assert digest_dict == digest_str

    def test_different_bodies_different_digests(self) -> None:
        """Different bodies should produce different digests."""
        assert compute("foo") != compute("bar")

    def test_empty_body(self) -> None:
        """Empty body should still produce a valid digest."""
        digest = compute("")
        assert digest.startswith("sha-256=")
        assert compute(b"") == digest

    def test_known_sha256_vector(self) -> None:
        """Empty string digest should match the known SHA-256 of empty bytes."""
        assert compute("") == "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"

    def test_large_body(self) -> None:
        """1MB body should compute and roundtrip-verify successfully."""
        body = b"x" * 1_000_000
        assert verify(compute(body), body) is True

    def test_unicode_body(self) -> None:
        """Unicode string and its UTF-8 encoding should produce the same digest."""
        text = "héllo wörld 🌍"
        assert compute(text) == compute(text.encode("utf-8"))

    def test_digest_is_valid_base64(self) -> None:
        """Digest payload should decode as valid base64 to exactly 32 bytes."""
        import base64

        digest = compute("some data")
        assert digest.startswith("sha-256=:") and digest.endswith(":")
        payload = digest.removeprefix("sha-256=:").removesuffix(":")
        raw = base64.b64decode(payload, validate=True)
        assert len(raw) == 32

    def test_preserves_insertion_order_like_mppx(self) -> None:
        """Dict digests hash JSON in insertion order, matching mppx's JSON.stringify."""
        body = {"z": "1", "a": "2"}
        # mppx: BodyDigest.compute({ z: '1', a: '2' })
        assert compute(body) == "sha-256=:WSxerte9Ij4rZhT5zPpISv1H2Sjidi2PaHo2Iu8d+Mc=:"
        assert compute(body) == compute('{"z":"1","a":"2"}')
        assert compute(body) != compute({"a": "2", "z": "1"})

    def test_nested_dict_preserves_insertion_order(self) -> None:
        """Nested dicts also keep insertion order."""
        body = {"outer_z": {"inner_b": 1, "inner_a": 2}, "outer_a": 3}
        assert compute(body) == "sha-256=:EVh89pgYAJz45/LcDMXKrGwCn8DVHGu3b28UfZw1dBE=:"
        assert compute(body) == compute(json.dumps(body, separators=(",", ":")))


class TestVerify:
    def test_matching_digest_returns_true(self) -> None:
        """Should return True when digest matches body."""
        body = {"amount": "1000", "currency": "USD"}
        digest = compute(body)
        assert verify(digest, body) is True

    def test_mismatched_digest_returns_false(self) -> None:
        """Should return False when digest doesn't match body."""
        digest = compute("original body")
        assert verify(digest, "different body") is False

    def test_roundtrip_str(self) -> None:
        """Compute then verify should always succeed for strings."""
        body = "test body content"
        assert verify(compute(body), body) is True

    def test_roundtrip_bytes(self) -> None:
        """Compute then verify should always succeed for bytes."""
        body = b"\x00\x01\x02"
        assert verify(compute(body), body) is True

    def test_roundtrip_dict(self) -> None:
        """Compute then verify should always succeed for dicts."""
        body = {"nested": {"key": [1, 2, 3]}}
        assert verify(compute(body), body) is True

    def test_tampered_digest(self) -> None:
        """Tampered digest value should fail verification."""
        body = "test"
        assert verify("sha-256=AAAA", body) is False

    def test_wrong_algorithm_prefix(self) -> None:
        """Digest with wrong algorithm prefix should fail verification."""
        assert verify("sha-512=AAAA", "test") is False

    def test_empty_digest_string(self) -> None:
        """Empty digest string should fail verification."""
        assert verify("", "test") is False


class TestJavaScriptKeyOrder:
    def test_integer_keys_first_like_json_stringify(self) -> None:
        """Integer-index keys come first in numeric order, like JSON.stringify."""
        body = {"b": 1, "1": 2}
        assert compute(body) == compute('{"1":2,"b":1}')
        body = {"z": "1", "10": "a", "2": "b", "a": "c"}
        assert compute(body) == compute('{"2":"b","10":"a","z":"1","a":"c"}')

    def test_non_index_numeric_keys_keep_insertion_order(self) -> None:
        """Leading zeros, negatives and keys above 2**32-2 are ordinary string keys."""
        body = {"b": 1, "01": 2, "-1": 3, "4294967295": 4, "4294967294": 5}
        assert compute(body) == compute('{"4294967294":5,"b":1,"01":2,"-1":3,"4294967295":4}')

    def test_nested_integer_keys(self) -> None:
        """Ordering applies inside nested dicts and lists."""
        body = {"x": [{"b": 1, "0": 2}], "5": {"a": 1, "3": 2}}
        assert compute(body) == compute('{"5":{"3":2,"a":1},"x":[{"0":2,"b":1}]}')


class TestLegacyDigest:
    def test_accepts_sorted_key_digest_for_dict(self) -> None:
        """Digests issued by earlier releases (sorted keys) still verify."""
        body = {"z": "1", "a": "2"}
        legacy = compute('{"a":"2","z":"1"}')
        assert compute(body) != legacy
        assert verify(legacy, body) is True

    def test_legacy_fallback_is_dict_only(self) -> None:
        """String bodies are hashed as-is with no fallback."""
        assert verify(compute('{"a":"2","z":"1"}'), '{"z":"1","a":"2"}') is False


class TestHostileInputs:
    def test_non_ascii_digest_returns_false(self) -> None:
        """A non-ASCII digest from an untrusted credential is rejected, not raised."""
        assert verify("sha-256=\u00e9", "test") is False
        assert verify("sha-256=\u00e9", {"a": 1}) is False

    def test_very_long_decimal_key_is_ordinary_string(self) -> None:
        """Digit-only keys beyond int()'s conversion limit do not raise."""
        key = "9" * 5000
        body = {"b": 1, key: 2}
        expected = '{"b":1,"' + key + '":2}'
        assert compute(body) == compute(expected)
        assert verify(compute(expected), body) is True


class TestLoneSurrogates:
    """Bodies holding lone UTF-16 surrogates hash like mppx instead of raising."""

    def test_dict_body_escapes_lone_surrogates_like_json_stringify(self) -> None:
        # json.loads accepts lone surrogate escapes; JSON.stringify re-escapes them.
        body = json.loads('{"\\ud800": "x\\udc00"}')
        assert compute(body) == compute(b'{"\\ud800":"x\\udc00"}')
        assert verify(compute(body), body) is True

    def test_dict_body_joins_surrogate_pairs(self) -> None:
        assert compute({"a": "\ud83d\ude00"}) == compute({"a": "\U0001f600"})

    def test_str_body_replaces_lone_surrogates_like_text_encoder(self) -> None:
        assert compute("a\ud800b") == compute("a\ufffdb".encode())
        assert compute("\ud83d\ude00") == compute("\U0001f600".encode())


class TestRfc9530ByteSequence:
    HELLO = "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ="

    def test_accepts_byte_sequence(self) -> None:
        assert verify(f"sha-256=:{self.HELLO}:", "hello")
        assert verify("sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:", b"")
        assert not verify(f"sha-256=:{self.HELLO}:", "changed body")

    def test_accepts_unpadded_byte_sequence(self) -> None:
        unpadded = self.HELLO.rstrip("=")
        assert verify(f"sha-256=:{unpadded}:", "hello")
        assert not verify(f"sha-256=:{unpadded}:", "changed body")

    @pytest.mark.parametrize(
        "template",
        [
            "sha-256=:{h}",
            "sha-256={h}:",
            "sha-256=::{h}::",
            "sha-256=:{h}: ",
            "sha-256=:{h}:;param=1",
            "SHA-256=:{h}:",
        ],
    )
    def test_rejects_malformed_byte_sequences(self, template: str) -> None:
        assert not verify(template.format(h=self.HELLO), "hello")
        assert not verify("sha-256=::", "hello")
