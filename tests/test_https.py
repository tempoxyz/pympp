"""Unit tests for the HTTPS-only mode's URL checks."""

from __future__ import annotations

from mpp import _https  # pyright: ignore[reportPrivateUsage]


def test_is_secure_url() -> None:
    assert _https.is_secure_url("https://api.example.com/paid")
    assert _https.is_secure_url("http://localhost:8080/paid")
    assert _https.is_secure_url("http://127.0.0.1/paid")
    assert _https.is_secure_url("http://[::1]/paid")
    assert not _https.is_secure_url("http://api.example.com/paid")
    assert not _https.is_secure_url("ws://api.example.com/paid")
    assert not _https.is_secure_url("/paid")
    assert not _https.is_secure_url("https:///paid")
    assert not _https.is_secure_url("http://[::1/paid")


def test_allows_request() -> None:
    assert _https.allows_request("https://api.example.com/paid", {})
    assert _https.allows_request("http://localhost/paid", {})
    assert not _https.allows_request("http://api.example.com/paid", {})
    assert not _https.allows_request("http://[::1/paid", {})
    assert _https.allows_request("http://api.example.com/paid", {"x-forwarded-proto": "https"})
    assert not _https.allows_request(
        "https://api.example.com/paid", {"x-forwarded-proto": "http, https"}
    )
