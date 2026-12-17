"""Environment proxy settings for the httpx clients and transports pympp creates.

An ``httpx.AsyncClient`` built without a transport reads ``HTTP_PROXY``, ``HTTPS_PROXY``,
``ALL_PROXY`` and ``NO_PROXY`` (``trust_env``), but a bare ``httpx.AsyncHTTPTransport``
ignores them. httpx also treats a ``NO_PROXY`` address range such as ``100.64.0.0/10`` as one
host, and an IPv6 range such as ``fd7a:115c:a1e0::/48`` makes client construction raise
``httpx.InvalidURL``, as does a proxy httpx can't use (``ALL_PROXY=socks://...``, or
``socks5://`` without ``socksio``). These helpers route requests as ``httpx.AsyncClient``
does, send every address in a ``NO_PROXY`` range direct, and skip settings httpx can't use
with a warning.
"""

from __future__ import annotations

import importlib.util
import ipaddress
import logging
import re
from typing import Any
from urllib.request import getproxies

import httpx

from mpp import _https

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


def _no_proxy_network(entry: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """The address range a ``NO_PROXY`` entry such as ``10.0.0.0/8`` names, or ``None``."""
    if "/" not in entry or "://" in entry:
        return None
    try:
        return ipaddress.ip_network(entry.strip("[]"), strict=False)
    except ValueError:
        return None


def no_proxy_networks() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """The address ranges in ``NO_PROXY``, whose addresses always go direct."""
    entries = (part.strip() for part in getproxies().get("no", "").split(","))
    return tuple(network for entry in entries if (network := _no_proxy_network(entry)))


def _has_socksio() -> bool:
    return importlib.util.find_spec("socksio") is not None


def _proxy_problem(url: str) -> str | None:
    """Why httpx can't build a transport for proxy ``url``, or ``None`` when it can."""
    try:
        scheme = httpx.Proxy(url).url.scheme
    except (httpx.InvalidURL, ValueError, TypeError):
        return "httpx supports only http, https, socks5 and socks5h proxy URLs"
    if scheme in ("socks5", "socks5h") and not _has_socksio():
        return "SOCKS proxies need the socksio package (pip install 'httpx[socks]')"
    return None


def _is_loopback(host: str) -> bool:
    """Whether ``host`` is loopback: ``localhost``, ``*.localhost``, ``127.0.0.0/8`` or ``::1``."""
    host = host.lower().rstrip(".")
    return host.endswith(".localhost") or _https.is_loopback(host)


def _warn_once(key: str, message: str, *args: object) -> None:
    if key not in _warned_entries:
        _warned_entries.add(key)
        logger.warning(message, *args)


def _parses(pattern: str) -> bool:
    try:
        httpx.URL(pattern)
    except (httpx.InvalidURL, ValueError):
        return False
    return True


def environment_proxies() -> tuple[dict[str, str | None], tuple[str, ...]]:
    """Return the proxy routes httpx builds from the environment, and the settings skipped.

    Routes map an httpx mount pattern to a proxy URL, or to ``None`` for a ``NO_PROXY``
    entry that goes direct, as httpx's ``trust_env`` does. A ``NO_PROXY`` entry httpx
    can't parse is left out, with a warning logged once per entry, and returned as skipped.
    So is a proxy httpx can't use, returned by its variable name (such as ``ALL_PROXY``):
    requests it would carry go direct.
    """
    info = getproxies()
    routes: dict[str, str | None] = {}
    skipped: list[str] = []
    for scheme in ("http", "https", "all"):
        proxy = info.get(scheme)
        if not proxy:
            continue
        url = proxy if "://" in proxy else f"http://{proxy}"
        problem = _proxy_problem(url)
        if problem is None:
            routes[f"{scheme}://"] = url
            continue
        variable = f"{scheme.upper()}_PROXY"
        skipped.append(variable)
        # The URL may carry credentials, so the warning names only the variable.
        _warn_once(
            f"{variable}={url}",
            "Ignoring %s: %s, so requests it would carry go direct.",
            variable,
            problem,
        )
    proxied = bool(routes)
    for entry in (part.strip() for part in info.get("no", "").split(",")):
        if entry == "*":
            # As in curl and httpx, NO_PROXY=* turns every proxy off.
            return {}, tuple(skipped)
        if not entry or _no_proxy_network(entry) is not None:
            # Address ranges are matched by no_proxy_networks, not by a mount pattern.
            continue
        pattern = _no_proxy_pattern(entry)
        if _parses(pattern):
            routes[pattern] = None
            continue
        skipped.append(entry)
        # Without a proxy the entry changes nothing, so only a proxied setup hears of it.
        if proxied:
            _warn_once(
                entry,
                "Ignoring NO_PROXY entry %r: httpx can't parse it, so requests to it use "
                "the configured proxy.",
                entry,
            )
    return routes, tuple(skipped)


def async_client(**kwargs: Any) -> httpx.AsyncClient:
    """Create ``httpx.AsyncClient(**kwargs)``, skipping proxy settings httpx can't use.

    Without a ``transport``, ``proxy`` or ``mounts`` option, and unless ``trust_env`` is
    false, the client honors the environment's proxies like a plain ``httpx.AsyncClient``.
    """
    if kwargs.get("trust_env", True) and not kwargs.keys() & {"transport", "proxy", "mounts"}:
        routes, skipped = environment_proxies()
        networks = no_proxy_networks()
        if skipped or networks:
            options = {key: kwargs.pop(key) for key in _TRANSPORT_OPTIONS if key in kwargs}
            if all(proxy is None for proxy in routes.values()):
                kwargs["transport"] = httpx.AsyncHTTPTransport(**options)
            else:
                kwargs["transport"] = EnvironmentProxyTransport(routes, networks, **options)
    return httpx.AsyncClient(**kwargs)


def async_transport() -> httpx.AsyncBaseTransport:
    """Return a transport that sends requests as ``httpx.AsyncClient()`` would.

    Requests go through the proxy the environment names for their URL, as with
    ``trust_env``, except that loopback hosts always go direct; without proxy settings this
    is a plain ``httpx.AsyncHTTPTransport``.
    """
    routes, _ = environment_proxies()
    if all(proxy is None for proxy in routes.values()):
        return httpx.AsyncHTTPTransport()
    return EnvironmentProxyTransport(routes, no_proxy_networks())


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
    :func:`environment_proxies` returns them, and requests to an address in ``networks``
    (the ``NO_PROXY`` ranges) go direct. Requests to loopback hosts (``localhost``,
    ``*.localhost``, ``127.0.0.0/8``, ``::1``) always go direct, whatever ``NO_PROXY``
    says: HTTPS-only mode lets credentials go to them over plain HTTP because the traffic
    stays on the host. ``options`` (such as ``verify``) configure every inner transport.
    """

    def __init__(
        self,
        routes: dict[str, str | None],
        networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
        **options: Any,
    ) -> None:
        self._direct: httpx.AsyncBaseTransport = httpx.AsyncHTTPTransport(**options)
        self._networks = networks
        mounts: list[tuple[_Pattern, httpx.AsyncBaseTransport | None]] = [
            (
                _Pattern(pattern),
                None if proxy is None else httpx.AsyncHTTPTransport(proxy=proxy, **options),
            )
            for pattern, proxy in routes.items()
        ]
        self._mounts: list[tuple[_Pattern, httpx.AsyncBaseTransport | None]] = sorted(
            mounts, key=lambda mount: mount[0].priority
        )

    def transport_for(self, url: httpx.URL) -> httpx.AsyncBaseTransport:
        """The transport that sends a request to ``url``."""
        if _is_loopback(url.host) or self._in_networks(url.host):
            return self._direct
        for pattern, transport in self._mounts:
            if pattern.matches(url):
                return self._direct if transport is None else transport
        return self._direct

    def _in_networks(self, host: str) -> bool:
        if not self._networks:
            return False
        try:
            address = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            return False
        return any(address in network for network in self._networks)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self.transport_for(request.url).handle_async_request(request)

    async def aclose(self) -> None:
        await self._direct.aclose()
        for _, transport in self._mounts:
            if transport is not None:
                await transport.aclose()
