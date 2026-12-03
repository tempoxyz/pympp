"""HTTPS-only mode (mppx ``requireHttps``, ``MPP_REQUIRE_HTTPS``).

Servers answer 400 instead of a Challenge to a request that did not use HTTPS, and clients
refuse to send a Credential to a plain ``http:`` URL on a host other than loopback
(draft-httpauth-payment, transport security).
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from urllib.parse import urlsplit

ENV_NAME = "MPP_REQUIRE_HTTPS"

_IPV4_LOOPBACK = re.compile(r"^127(\.\d{1,3}){3}$")


def required() -> bool:
    """Whether ``MPP_REQUIRE_HTTPS`` (``1`` or ``true``) turns on HTTPS-only mode."""
    return os.environ.get(ENV_NAME, "").strip().lower() in ("1", "true")


def is_loopback(host: str) -> bool:
    """Whether a host is loopback: ``localhost``, ``127.0.0.0/8`` or ``::1``."""
    host = host.lower()
    return host in ("localhost", "::1", "[::1]") or _IPV4_LOOPBACK.match(host) is not None


def is_secure_url(url: str) -> bool:
    """Whether a Credential may be sent to ``url``: any URL but ``http:`` or ``ws:`` to a host
    other than loopback. A URL without a scheme or host is refused."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
    except ValueError:
        return False
    if not parts.scheme or not host:
        return False
    return parts.scheme.lower() not in ("http", "ws") or is_loopback(host)


def allows_request(url: str, headers: Mapping[str, str]) -> bool:
    """Whether a server request arrived over HTTPS.

    The first ``X-Forwarded-Proto`` value decides when present; otherwise the URL must be
    ``https:`` or its host loopback. Behind a TLS-terminating proxy, have it set the header.
    """
    forwarded = headers.get("x-forwarded-proto")
    if forwarded is not None:
        return forwarded.split(",", 1)[0].strip().lower() == "https"
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
    except ValueError:
        return False
    return parts.scheme.lower() == "https" or is_loopback(host)
