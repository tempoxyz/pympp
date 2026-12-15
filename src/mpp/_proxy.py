"""Environment proxy settings for the httpx clients and transports pympp creates.

An ``httpx.AsyncClient`` built without a transport reads ``HTTP_PROXY``, ``HTTPS_PROXY``,
``ALL_PROXY`` and ``NO_PROXY`` (``trust_env``), but a bare ``httpx.AsyncHTTPTransport``
ignores them, and a ``NO_PROXY`` entry httpx can't parse as a URL host (such as the IPv6
CIDR ``fd7a:115c:a1e0::/48``) makes client construction raise ``httpx.InvalidURL``. These
helpers route requests as ``httpx.AsyncClient`` does and skip such entries with a warning.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from typing import Any
from urllib.request import getproxies

import httpx

logger = logging.getLogger(__name__)

_warned_entries: set[str] = set()

# Client options that configure the transport rather than the client.
_TRANSPORT_OPTIONS = ("verify", "cert", "http1", "http2", "limits")


def _is_ip(host: str, version: type[ipaddress.IPv4Address | ipaddress.IPv6Address]) -> bool:
    try:
        version(host.split("/")[0])
    except ValueError:
        return False
    return True


def _no_proxy_pattern(entry: str) -> str:
    """The httpx mount pattern for a ``NO_PROXY`` entry (httpx ``get_environment_proxies``)."""
    if "://" in entry:
        return entry
    if _is_ip(entry, ipaddress.IPv4Address):
        return f"all://{entry}"
    if _is_ip(entry, ipaddress.IPv6Address):
        return f"all://[{entry}]"
    if entry.lower() == "localhost":
        return f"all://{entry}"
    return f"all://*{entry}"


def _parses(pattern: str) -> bool:
    try:
        httpx.URL(pattern)
    except (httpx.InvalidURL, ValueError):
        return False
    return True


def environment_proxies() -> tuple[dict[str, str | None], tuple[str, ...]]:
    """Return the proxy routes httpx builds from the environment, and the entries skipped.

    Routes map an httpx mount pattern to a proxy URL, or to ``None`` for a ``NO_PROXY``
    entry that goes direct, as httpx's ``trust_env`` does. A ``NO_PROXY`` entry httpx
    can't parse is left out, with a warning logged once per entry, and returned as skipped.
    """
    info = getproxies()
    routes: dict[str, str | None] = {}
    for scheme in ("http", "https", "all"):
        proxy = info.get(scheme)
        if proxy:
            routes[f"{scheme}://"] = proxy if "://" in proxy else f"http://{proxy}"
    proxied = bool(routes)
    skipped: list[str] = []
    for entry in (part.strip() for part in info.get("no", "").split(",")):
        if entry == "*":
            # As in curl and httpx, NO_PROXY=* turns every proxy off.
            return {}, tuple(skipped)
        if not entry:
            continue
        pattern = _no_proxy_pattern(entry)
        if _parses(pattern):
            routes[pattern] = None
            continue
        skipped.append(entry)
        # Without a proxy the entry changes nothing, so only a proxied setup hears of it.
        if proxied and entry not in _warned_entries:
            _warned_entries.add(entry)
            logger.warning(
                "Ignoring NO_PROXY entry %r: httpx can't parse it, so requests to it use "
                "the configured proxy. List host names or addresses instead of IPv6 ranges.",
                entry,
            )
    return routes, tuple(skipped)


def async_client(**kwargs: Any) -> httpx.AsyncClient:
    """Create ``httpx.AsyncClient(**kwargs)``, skipping ``NO_PROXY`` entries httpx can't parse.

    Without a ``transport``, ``proxy`` or ``mounts`` option, and unless ``trust_env`` is
    false, the client honors the environment's proxies like a plain ``httpx.AsyncClient``.
    """
    if kwargs.get("trust_env", True) and not kwargs.keys() & {"transport", "proxy", "mounts"}:
        routes, skipped = environment_proxies()
        if skipped:
            options = {key: kwargs.pop(key) for key in _TRANSPORT_OPTIONS if key in kwargs}
            kwargs["transport"] = httpx.AsyncHTTPTransport(**options)
            kwargs["mounts"] = {
                pattern: None if proxy is None else httpx.AsyncHTTPTransport(proxy=proxy, **options)
                for pattern, proxy in routes.items()
            }
    return httpx.AsyncClient(**kwargs)


def async_transport() -> httpx.AsyncBaseTransport:
    """Return a transport that sends requests as ``httpx.AsyncClient()`` would.

    Requests go through the proxy the environment names for their URL, as with
    ``trust_env``; without proxy settings this is a plain ``httpx.AsyncHTTPTransport``.
    """
    routes, _ = environment_proxies()
    if all(proxy is None for proxy in routes.values()):
        return httpx.AsyncHTTPTransport()
    return EnvironmentProxyTransport(routes)


class _Pattern:
    """A mount pattern, matched as httpx's ``URLPattern`` matches it."""

    def __init__(self, pattern: str) -> None:
        url = httpx.URL(pattern)
        self.scheme = "" if url.scheme == "all" else url.scheme
        self.host = "" if url.host == "*" else url.host
        self.port = url.port
        self.host_regex: re.Pattern[str] | None
        if not self.host:
            self.host_regex = None
        elif self.host.startswith("*."):
            # *.example.com matches www.example.com, not example.com.
            self.host_regex = re.compile(f"^.+\\.{re.escape(self.host[2:])}$")
        elif self.host.startswith("*"):
            # *example.com matches www.example.com and example.com.
            self.host_regex = re.compile(f"^(.+\\.)?{re.escape(self.host[1:])}$")
        else:
            self.host_regex = re.compile(f"^{re.escape(self.host)}$")

    def matches(self, url: httpx.URL) -> bool:
        if self.scheme and self.scheme != url.scheme:
            return False
        if self.host_regex is not None and not self.host_regex.match(url.host):
            return False
        return self.port is None or self.port == url.port

    @property
    def priority(self) -> tuple[int, int, int]:
        # Most specific first: a port, then a longer host, then a longer scheme.
        return (0 if self.port is not None else 1, -len(self.host), -len(self.scheme))


class EnvironmentProxyTransport(httpx.AsyncBaseTransport):
    """Send each request directly or through a proxy by its URL, as httpx client mounts do.

    ``routes`` maps httpx mount patterns to a proxy URL or ``None`` (direct), as
    :func:`environment_proxies` returns them.
    """

    def __init__(self, routes: dict[str, str | None]) -> None:
        self._direct = httpx.AsyncHTTPTransport()
        mounts = [
            (_Pattern(pattern), None if proxy is None else httpx.AsyncHTTPTransport(proxy=proxy))
            for pattern, proxy in routes.items()
        ]
        self._mounts = sorted(mounts, key=lambda mount: mount[0].priority)

    def transport_for(self, url: httpx.URL) -> httpx.AsyncBaseTransport:
        """The transport that sends a request to ``url``."""
        for pattern, transport in self._mounts:
            if pattern.matches(url):
                return self._direct if transport is None else transport
        return self._direct

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self.transport_for(request.url).handle_async_request(request)

    async def aclose(self) -> None:
        await self._direct.aclose()
        for _, transport in self._mounts:
            if transport is not None:
                await transport.aclose()
