"""Environment proxy routing for the httpx clients and transports pympp creates."""

from __future__ import annotations

import logging

import httpx
import pytest
from pytest_httpx import HTTPXMock

from mpp import _proxy
from mpp._proxy import (
    EnvironmentProxyTransport,
    async_client,
    async_transport,
    environment_proxies,
)
from mpp.client.transport import PaymentTransport
from mpp.methods.tempo._rpc import _rpc_call  # pyright: ignore[reportPrivateUsage]

PROXY = "http://proxy.test:3128"
# A common NO_PROXY value: the last entry is the Tailscale IPv6 range, which httpx can't parse.
NO_PROXY = (
    "localhost,127.0.0.1,::1,.svc,.cluster.local,example.org,100.64.0.0/10,fd7a:115c:a1e0::/48"
)
PARSEABLE_NO_PROXY = NO_PROXY.rsplit(",", 1)[0]

_PROXY_VARIABLES = ("http_proxy", "https_proxy", "all_proxy", "no_proxy", "REQUEST_METHOD")


@pytest.fixture
def proxy_env(monkeypatch: pytest.MonkeyPatch):
    """Clear proxy settings, then return a setter for the ones a test needs."""
    for name in _PROXY_VARIABLES:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)
    monkeypatch.setattr(_proxy, "_warned_entries", set())

    def set_env(**variables: str) -> None:
        for name, value in variables.items():
            monkeypatch.setenv(name, value)

    return set_env


URLS = [
    "https://mpp.dev/api/ping",
    "http://mpp.dev/api/ping",
    "http://localhost:8000/paid",
    "http://127.0.0.1:4003/v1/fortune",
    "http://[::1]:4003/v1/fortune",
    "https://api.default.svc/rpc",
    "https://svc/rpc",
    "https://example.org/",
    "https://www.example.org/",
    "https://notexample.org/",
    "http://100.64.0.0/",
    "http://100.64.0.1/",
]


def _is_direct_in_httpx(client: httpx.AsyncClient, url: str) -> bool:
    transport_for_url = client._transport_for_url  # pyright: ignore[reportPrivateUsage]
    return transport_for_url(httpx.URL(url)) is client._transport  # pyright: ignore[reportPrivateUsage]


class TestEnvironmentProxies:
    def test_matches_httpx_routes(self, proxy_env) -> None:
        proxy_env(HTTPS_PROXY=PROXY, HTTP_PROXY="proxy.test:3128", NO_PROXY=PARSEABLE_NO_PROXY)
        routes, skipped = environment_proxies()
        assert skipped == ()
        assert routes == {
            "http://": PROXY,
            "https://": PROXY,
            "all://localhost": None,
            "all://127.0.0.1": None,
            "all://[::1]": None,
            "all://*.svc": None,
            "all://*.cluster.local": None,
            "all://*example.org": None,
            "all://100.64.0.0/10": None,
        }

    def test_skips_entries_httpx_cannot_parse_and_warns_once(
        self, proxy_env, caplog: pytest.LogCaptureFixture
    ) -> None:
        proxy_env(HTTPS_PROXY=PROXY, NO_PROXY=NO_PROXY)
        with pytest.raises(httpx.InvalidURL):
            httpx.AsyncClient()
        with caplog.at_level(logging.WARNING, logger="mpp._proxy"):
            routes, skipped = environment_proxies()
            environment_proxies()
        assert skipped == ("fd7a:115c:a1e0::/48",)
        assert "all://localhost" in routes
        assert not any("fd7a" in pattern for pattern in routes)
        warnings = [r.getMessage() for r in caplog.records if r.name == "mpp._proxy"]
        assert len(warnings) == 1
        assert "Ignoring NO_PROXY entry 'fd7a:115c:a1e0::/48'" in warnings[0]

    def test_does_not_warn_without_a_proxy(
        self, proxy_env, caplog: pytest.LogCaptureFixture
    ) -> None:
        proxy_env(NO_PROXY=NO_PROXY)
        with caplog.at_level(logging.WARNING, logger="mpp._proxy"):
            routes, skipped = environment_proxies()
        assert skipped == ("fd7a:115c:a1e0::/48",)
        assert all(proxy is None for proxy in routes.values())
        assert not [r for r in caplog.records if r.name == "mpp._proxy"]

    def test_no_proxy_wildcard_turns_proxies_off(self, proxy_env) -> None:
        proxy_env(HTTPS_PROXY=PROXY, NO_PROXY="fd7a:115c:a1e0::/48,*")
        assert environment_proxies() == ({}, ("fd7a:115c:a1e0::/48",))

    def test_full_url_entries_are_kept(self, proxy_env) -> None:
        proxy_env(ALL_PROXY=PROXY, NO_PROXY="https://internal.test:8443")
        routes, _ = environment_proxies()
        assert routes == {"all://": PROXY, "https://internal.test:8443": None}


class TestAsyncClient:
    async def test_builds_with_an_unparseable_no_proxy_entry(self, proxy_env) -> None:
        proxy_env(HTTPS_PROXY=PROXY, HTTP_PROXY=PROXY, NO_PROXY=NO_PROXY)
        async with async_client(timeout=5, verify=True) as client:
            assert client.timeout == httpx.Timeout(5)
            assert _is_direct_in_httpx(client, "http://localhost:8000/")
            assert _is_direct_in_httpx(client, "https://api.default.svc/")
            assert not _is_direct_in_httpx(client, "https://mpp.dev/")

    async def test_is_a_plain_client_when_nothing_is_skipped(self, proxy_env) -> None:
        proxy_env(HTTPS_PROXY=PROXY, NO_PROXY=PARSEABLE_NO_PROXY)
        async with async_client() as client, httpx.AsyncClient() as plain:
            for url in URLS:
                assert _is_direct_in_httpx(client, url) == _is_direct_in_httpx(plain, url), url

    async def test_respects_trust_env_false(self, proxy_env) -> None:
        proxy_env(HTTPS_PROXY=PROXY, NO_PROXY=NO_PROXY)
        async with async_client(trust_env=False) as client:
            assert _is_direct_in_httpx(client, "https://mpp.dev/")

    async def test_rpc_calls_survive_an_unparseable_no_proxy_entry(
        self, proxy_env, httpx_mock: HTTPXMock
    ) -> None:
        proxy_env(HTTPS_PROXY=PROXY, NO_PROXY=NO_PROXY)
        httpx_mock.add_response(
            url="https://rpc.test", json={"jsonrpc": "2.0", "id": 1, "result": "0xa5bf"}
        )
        assert await _rpc_call("https://rpc.test", "eth_chainId", []) == "0xa5bf"


class TestAsyncTransport:
    def test_is_a_plain_transport_without_proxies(self, proxy_env) -> None:
        proxy_env(NO_PROXY=NO_PROXY)
        assert type(async_transport()) is httpx.AsyncHTTPTransport

    async def test_routes_like_an_httpx_client(self, proxy_env) -> None:
        proxy_env(HTTPS_PROXY=PROXY, HTTP_PROXY=PROXY, NO_PROXY=PARSEABLE_NO_PROXY)
        transport = async_transport()
        assert isinstance(transport, EnvironmentProxyTransport)
        direct = transport.transport_for(httpx.URL("http://localhost/"))
        async with transport, httpx.AsyncClient() as plain:
            for url in URLS:
                ours = transport.transport_for(httpx.URL(url)) is direct
                assert ours == _is_direct_in_httpx(plain, url), url
            assert transport.transport_for(httpx.URL("https://mpp.dev/")) is not direct

    async def test_more_specific_routes_win(self, proxy_env) -> None:
        transport = EnvironmentProxyTransport(
            {"all://": PROXY, "https://": PROXY, "all://*.test": None, "https://a.test:8443": PROXY}
        )
        async with transport:
            direct = transport.transport_for(httpx.URL("https://b.test/"))
            assert transport.transport_for(httpx.URL("https://a.test/")) is direct
            assert transport.transport_for(httpx.URL("https://a.test:8443/")) is not direct
            assert transport.transport_for(httpx.URL("ftp://other/")) is not direct
            assert transport.transport_for(httpx.URL("https://other/")) is not direct

    async def test_unmatched_urls_go_direct(self) -> None:
        async with EnvironmentProxyTransport({"https://": PROXY}) as transport:
            proxied = transport.transport_for(httpx.URL("https://mpp.dev/"))
            assert transport.transport_for(httpx.URL("http://mpp.dev/")) is not proxied

    async def test_sends_through_the_routed_transport(
        self, proxy_env, httpx_mock: HTTPXMock
    ) -> None:
        proxy_env(HTTPS_PROXY=PROXY, NO_PROXY=NO_PROXY)
        httpx_mock.add_response(url="https://mpp.dev/api/ping", text="pong")
        httpx_mock.add_response(url="http://localhost:8000/health", text="ok")
        async with httpx.AsyncClient(transport=async_transport()) as client:
            assert (await client.get("https://mpp.dev/api/ping")).text == "pong"
            assert (await client.get("http://localhost:8000/health")).text == "ok"

    def test_payment_transport_honors_proxy_settings_by_default(self, proxy_env) -> None:
        proxy_env(HTTPS_PROXY=PROXY, NO_PROXY=NO_PROXY)
        inner = PaymentTransport(methods=[])._inner  # pyright: ignore[reportPrivateUsage]
        assert isinstance(inner, EnvironmentProxyTransport)
        assert inner.transport_for(httpx.URL("https://mpp.dev/")) is not inner.transport_for(
            httpx.URL("http://127.0.0.1:4003/")
        )

    async def test_payment_transport_pays_through_the_proxy_route(
        self, proxy_env, httpx_mock: HTTPXMock
    ) -> None:
        proxy_env(HTTPS_PROXY=PROXY, NO_PROXY=NO_PROXY)
        httpx_mock.add_response(url="https://mpp.dev/api/ping", text="pong")
        async with httpx.AsyncClient(transport=PaymentTransport(methods=[])) as client:
            assert (await client.get("https://mpp.dev/api/ping")).text == "pong"
