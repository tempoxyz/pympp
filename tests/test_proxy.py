"""Environment proxy routing for the httpx clients and transports pympp creates."""

from __future__ import annotations

import importlib.util
import logging

import httpx
import pytest
from pytest_httpx import HTTPXMock

from mpp import _https, _proxy
from mpp._proxy import (
    EnvironmentProxyTransport,
    async_client,
    async_transport,
    environment_proxies,
)
from mpp.client import ANY_ORIGIN
from mpp.client.transport import PaymentClient, PaymentTransport
from mpp.methods.tempo._rpc import _rpc_call  # pyright: ignore[reportPrivateUsage]

PROXY = "http://proxy.test:3128"
# A common NO_PROXY value, ending with the Tailscale ranges: httpx reads 100.64.0.0/10 as one
# host and can't parse the IPv6 range at all.
NO_PROXY = (
    "localhost,127.0.0.1,::1,.svc,.cluster.local,example.org,100.64.0.0/10,fd7a:115c:a1e0::/48"
)
# The same hosts without the ranges, which httpx routes like pympp.
HOST_NO_PROXY = NO_PROXY.rsplit(",", 2)[0]
# A NO_PROXY entry that is neither a host nor a valid range.
BAD_ENTRY = "fd7a:115c:a1e0::/200"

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


# With NO_PROXY set to NO_PROXY and an HTTP and HTTPS proxy.
DIRECT_URLS = [
    "http://localhost:8000/",
    "https://api.default.svc/",
    "http://100.64.0.1/",
    "http://100.127.255.254:8080/",
    "http://[fd7a:115c:a1e0::1]/",
    "https://[fd7a:115c:a1e0:ab12::53]:8443/",
]
PROXIED_URLS = [
    "https://mpp.dev/",
    "http://100.128.0.1/",
    "http://[fd7a:115c:a1e1::1]/",
    "http://[2001:db8::1]/",
]


def _is_direct_in_httpx(client: httpx.AsyncClient, url: str) -> bool:
    transport_for_url = client._transport_for_url  # pyright: ignore[reportPrivateUsage]
    return transport_for_url(httpx.URL(url)) is client._transport  # pyright: ignore[reportPrivateUsage]


def _is_direct_in_client(client: httpx.AsyncClient, url: str) -> bool:
    """Whether ``client`` sends a request to ``url`` direct (httpx mounts or ours)."""
    transport = client._transport  # pyright: ignore[reportPrivateUsage]
    if isinstance(transport, EnvironmentProxyTransport):
        direct = transport.transport_for(httpx.URL("http://localhost/"))
        return transport.transport_for(httpx.URL(url)) is direct
    return _is_direct_in_httpx(client, url)


class TestEnvironmentProxies:
    def test_matches_httpx_routes(self, proxy_env) -> None:
        proxy_env(HTTPS_PROXY=PROXY, HTTP_PROXY="proxy.test:3128", NO_PROXY=NO_PROXY)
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
        }

    def test_skips_entries_httpx_cannot_parse_and_warns_once(
        self, proxy_env, caplog: pytest.LogCaptureFixture
    ) -> None:
        proxy_env(HTTPS_PROXY=PROXY, NO_PROXY=f"{NO_PROXY},{BAD_ENTRY}")
        with pytest.raises(httpx.InvalidURL):
            httpx.AsyncClient()
        with caplog.at_level(logging.WARNING, logger="mpp._proxy"):
            routes, skipped = environment_proxies()
            environment_proxies()
        assert skipped == (BAD_ENTRY,)
        assert "all://localhost" in routes
        assert not any("fd7a" in pattern for pattern in routes)
        warnings = [r.getMessage() for r in caplog.records if r.name == "mpp._proxy"]
        assert len(warnings) == 1
        assert f"Ignoring NO_PROXY entry '{BAD_ENTRY}'" in warnings[0]

    def test_ranges_are_networks_not_routes(self, proxy_env) -> None:
        proxy_env(HTTPS_PROXY=PROXY, NO_PROXY=NO_PROXY)
        routes, skipped = environment_proxies()
        assert skipped == ()
        assert not any("100.64" in pattern or "fd7a" in pattern for pattern in routes)
        assert [str(n) for n in _proxy.no_proxy_networks()] == [
            "100.64.0.0/10",
            "fd7a:115c:a1e0::/48",
        ]

    def test_does_not_warn_without_a_proxy(
        self, proxy_env, caplog: pytest.LogCaptureFixture
    ) -> None:
        proxy_env(NO_PROXY=f"{NO_PROXY},{BAD_ENTRY}")
        with caplog.at_level(logging.WARNING, logger="mpp._proxy"):
            routes, skipped = environment_proxies()
        assert skipped == (BAD_ENTRY,)
        assert all(proxy is None for proxy in routes.values())
        assert not [r for r in caplog.records if r.name == "mpp._proxy"]

    def test_no_proxy_wildcard_turns_proxies_off(self, proxy_env) -> None:
        proxy_env(HTTPS_PROXY=PROXY, NO_PROXY=f"{BAD_ENTRY},*")
        assert environment_proxies() == ({}, (BAD_ENTRY,))

    def test_full_url_entries_are_kept(self, proxy_env) -> None:
        proxy_env(ALL_PROXY=PROXY, NO_PROXY="https://internal.test:8443")
        routes, _ = environment_proxies()
        assert routes == {"all://": PROXY, "https://internal.test:8443": None}


class TestAsyncClient:
    async def test_builds_with_an_unparseable_no_proxy_entry(self, proxy_env) -> None:
        proxy_env(HTTPS_PROXY=PROXY, HTTP_PROXY=PROXY, NO_PROXY=NO_PROXY)
        async with async_client(timeout=5, verify=True) as client:
            assert client.timeout == httpx.Timeout(5)
            for url in DIRECT_URLS:
                assert _is_direct_in_client(client, url), url
            for url in PROXIED_URLS:
                assert not _is_direct_in_client(client, url), url

    async def test_is_a_plain_client_when_nothing_is_skipped(self, proxy_env) -> None:
        proxy_env(HTTPS_PROXY=PROXY, NO_PROXY=HOST_NO_PROXY)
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
        proxy_env(HTTPS_PROXY=PROXY, HTTP_PROXY=PROXY, NO_PROXY=HOST_NO_PROXY)
        transport = async_transport()
        assert isinstance(transport, EnvironmentProxyTransport)
        direct = transport.transport_for(httpx.URL("http://localhost/"))
        async with transport, httpx.AsyncClient() as plain:
            for url in URLS:
                ours = transport.transport_for(httpx.URL(url)) is direct
                assert ours == _is_direct_in_httpx(plain, url), url
            assert transport.transport_for(httpx.URL("https://mpp.dev/")) is not direct

    async def test_no_proxy_ranges_go_direct(self, proxy_env) -> None:
        proxy_env(HTTPS_PROXY=PROXY, HTTP_PROXY=PROXY, NO_PROXY=NO_PROXY)
        transport = async_transport()
        assert isinstance(transport, EnvironmentProxyTransport)
        direct = transport.transport_for(httpx.URL("http://localhost/"))
        async with transport:
            for url in DIRECT_URLS:
                assert transport.transport_for(httpx.URL(url)) is direct, url
            for url in PROXIED_URLS:
                assert transport.transport_for(httpx.URL(url)) is not direct, url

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

    def test_payment_transport_honors_proxy_settings_with_trust_env(self, proxy_env) -> None:
        proxy_env(HTTPS_PROXY=PROXY, NO_PROXY=NO_PROXY)
        inner = PaymentTransport(methods=[], trust_env=True, allowed_origins=ANY_ORIGIN)._inner  # pyright: ignore[reportPrivateUsage]
        assert isinstance(inner, EnvironmentProxyTransport)
        assert inner.transport_for(httpx.URL("https://mpp.dev/")) is not inner.transport_for(
            httpx.URL("http://127.0.0.1:4003/")
        )

    async def test_payment_transport_pays_through_the_proxy_route(
        self, proxy_env, httpx_mock: HTTPXMock
    ) -> None:
        proxy_env(HTTPS_PROXY=PROXY, NO_PROXY=NO_PROXY)
        httpx_mock.add_response(url="https://mpp.dev/api/ping", text="pong")
        payments = PaymentTransport(methods=[], trust_env=True, allowed_origins=ANY_ORIGIN)
        async with httpx.AsyncClient(transport=payments) as client:
            assert (await client.get("https://mpp.dev/api/ping")).text == "pong"


LOOPBACK_URLS = [
    "http://localhost:8000/paid",
    "http://LOCALHOST/paid",
    "http://app.localhost:3000/paid",
    "http://127.0.0.1:4003/v1/fortune",
    "http://127.10.20.30/paid",
    "http://[::1]:4003/v1/fortune",
]


class _Recorder(httpx.AsyncBaseTransport):
    """Answers every request with 200 and remembers the URLs it was sent."""

    def __init__(self) -> None:
        self.urls: list[str] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.urls.append(str(request.url))
        return httpx.Response(200)


def _record_routes(transport: EnvironmentProxyTransport) -> tuple[_Recorder, _Recorder]:
    """Swap the transport's direct and proxied transports for recorders."""
    direct, proxied = _Recorder(), _Recorder()
    transport._direct = direct  # pyright: ignore[reportPrivateUsage]
    transport._mounts = [  # pyright: ignore[reportPrivateUsage]
        (pattern, None if inner is None else proxied)
        for pattern, inner in transport._mounts  # pyright: ignore[reportPrivateUsage]
    ]
    return direct, proxied


class TestLoopback:
    @pytest.mark.parametrize("url", LOOPBACK_URLS)
    async def test_loopback_goes_direct_without_no_proxy(self, proxy_env, url: str) -> None:
        proxy_env(HTTP_PROXY=PROXY, HTTPS_PROXY=PROXY, ALL_PROXY=PROXY)
        transport = async_transport()
        assert isinstance(transport, EnvironmentProxyTransport)
        async with transport:
            direct = transport.transport_for(httpx.URL(url))
            assert direct is transport.transport_for(httpx.URL("http://localhost/"))
            assert transport.transport_for(httpx.URL("https://mpp.dev/")) is not direct

    async def test_loopback_lookalikes_use_the_proxy(self, proxy_env) -> None:
        proxy_env(HTTP_PROXY=PROXY)
        transport = async_transport()
        assert isinstance(transport, EnvironmentProxyTransport)
        async with transport:
            direct = transport.transport_for(httpx.URL("http://localhost/"))
            for url in ("http://localhost.example.com/", "http://127.0.0.1.nip.io/"):
                assert transport.transport_for(httpx.URL(url)) is not direct, url

    async def test_require_https_payments_to_loopback_stay_on_the_host(self, proxy_env) -> None:
        # HTTPS-only mode lets Credentials go to loopback over plain HTTP, so those
        # requests must never leave the host through the proxy.
        proxy_env(HTTP_PROXY=PROXY, HTTPS_PROXY=PROXY)
        payments = PaymentTransport(
            methods=[], require_https=True, trust_env=True, allowed_origins=ANY_ORIGIN
        )
        inner = payments._inner  # pyright: ignore[reportPrivateUsage]
        assert isinstance(inner, EnvironmentProxyTransport)
        direct, proxied = _record_routes(inner)
        async with httpx.AsyncClient(transport=payments) as client:
            for url in LOOPBACK_URLS:
                assert (await client.get(url)).status_code == 200
            await client.get("https://mpp.dev/api/ping")
        assert len(direct.urls) == len(LOOPBACK_URLS)
        exempt = [url for url in direct.urls if _https.is_secure_url(url)]
        assert len(exempt) >= 4  # localhost, 127.0.0.0/8 and ::1
        assert proxied.urls == ["https://mpp.dev/api/ping"]


class TestTrustEnv:
    def test_payment_transport_opt_out_is_direct(self, proxy_env) -> None:
        proxy_env(HTTPS_PROXY=PROXY)
        transport = PaymentTransport(methods=[], trust_env=False, allowed_origins=ANY_ORIGIN)
        assert type(transport._inner) is httpx.AsyncHTTPTransport  # pyright: ignore[reportPrivateUsage]

    async def test_payment_transport_is_direct_by_default(
        self, proxy_env, httpx_mock: HTTPXMock
    ) -> None:
        # An enclosing client's trust_env can't reach the transport, so the transport
        # stays direct unless asked, and httpx.AsyncClient(trust_env=False) never proxies.
        proxy_env(HTTP_PROXY=PROXY, HTTPS_PROXY=PROXY, ALL_PROXY=PROXY)
        httpx_mock.add_response(url="http://mpp.dev/api/ping", text="pong")
        payments = PaymentTransport(methods=[], allowed_origins=ANY_ORIGIN)
        assert type(payments._inner) is httpx.AsyncHTTPTransport  # pyright: ignore[reportPrivateUsage]
        async with httpx.AsyncClient(transport=payments, trust_env=False) as client:
            assert (await client.get("http://mpp.dev/api/ping")).text == "pong"

    async def test_client_honors_proxy_settings_and_opt_out(self, proxy_env) -> None:
        from mpp.client._httpx import Client

        proxy_env(HTTPS_PROXY=PROXY)
        async with Client([], allowed_origins=ANY_ORIGIN) as proxied:
            payments = proxied._transport  # pyright: ignore[reportPrivateUsage]
            assert isinstance(payments, PaymentTransport)
            assert isinstance(payments._inner, EnvironmentProxyTransport)  # pyright: ignore[reportPrivateUsage]
        async with Client([], trust_env=False, allowed_origins=ANY_ORIGIN) as direct:
            payments = direct._transport  # pyright: ignore[reportPrivateUsage]
            assert isinstance(payments, PaymentTransport)
            assert type(payments._inner) is httpx.AsyncHTTPTransport  # pyright: ignore[reportPrivateUsage]

    def test_mpp_opt_out_is_direct(self, proxy_env) -> None:
        proxy_env(HTTPS_PROXY=PROXY)
        mpp = PaymentClient(methods=[], trust_env=False, allowed_origins=ANY_ORIGIN)
        inner = mpp.payment_transport._inner  # pyright: ignore[reportPrivateUsage]
        assert type(inner) is httpx.AsyncHTTPTransport

    async def test_mpp_client_trust_env_false_is_direct(self, proxy_env) -> None:
        proxy_env(HTTPS_PROXY=PROXY)
        mpp = PaymentClient(methods=[], allowed_origins=ANY_ORIGIN)
        shared = mpp.payment_transport
        assert isinstance(shared._inner, EnvironmentProxyTransport)  # pyright: ignore[reportPrivateUsage]
        async with mpp.client(trust_env=False) as client:
            payments = client._transport  # pyright: ignore[reportPrivateUsage]
            assert isinstance(payments, PaymentTransport)
            assert payments is not shared
            assert payments._runtime is shared._runtime  # pyright: ignore[reportPrivateUsage]
            assert type(payments._inner) is httpx.AsyncHTTPTransport  # pyright: ignore[reportPrivateUsage]
        assert isinstance(shared._inner, EnvironmentProxyTransport)  # pyright: ignore[reportPrivateUsage]
        async with mpp.client() as client:
            assert client._transport is shared  # pyright: ignore[reportPrivateUsage]

    async def test_mpp_client_trust_env_false_without_proxies_shares_the_transport(
        self, proxy_env
    ) -> None:
        mpp = PaymentClient(methods=[], allowed_origins=ANY_ORIGIN)
        async with mpp.client(trust_env=False) as client:
            assert client._transport is mpp.payment_transport  # pyright: ignore[reportPrivateUsage]

    async def test_session_manager_opt_out_is_direct(self, proxy_env) -> None:
        from mpp.methods.tempo.session.client import SessionManager
        from tests.test_session_client import ACCOUNT

        proxy_env(HTTPS_PROXY=PROXY)
        async with SessionManager(account=ACCOUNT, allowed_origins=ANY_ORIGIN) as proxied:
            assert isinstance(proxied._inner, EnvironmentProxyTransport)  # pyright: ignore[reportPrivateUsage]
        async with SessionManager(
            account=ACCOUNT, trust_env=False, allowed_origins=ANY_ORIGIN
        ) as direct:
            assert type(direct._inner) is httpx.AsyncHTTPTransport  # pyright: ignore[reportPrivateUsage]

    def test_siwx_transport_is_direct_unless_trust_env(self, proxy_env) -> None:
        from mpp.x402.siwx import SiwxTransport

        proxy_env(HTTPS_PROXY=PROXY)
        proxied = SiwxTransport(account=object(), trust_env=True)
        assert isinstance(proxied._inner, EnvironmentProxyTransport)  # pyright: ignore[reportPrivateUsage]
        direct = SiwxTransport(account=object())
        assert type(direct._inner) is httpx.AsyncHTTPTransport  # pyright: ignore[reportPrivateUsage]


class TestUnusableProxies:
    @pytest.mark.parametrize(
        "proxy",
        ["socks://user:secret@proxy.test:1080/", "ftp://proxy.test", "http://proxy.test:port"],
    )
    def test_skips_proxies_httpx_cannot_use_and_warns_once(
        self, proxy_env, caplog: pytest.LogCaptureFixture, proxy: str
    ) -> None:
        proxy_env(ALL_PROXY=proxy, HTTPS_PROXY=PROXY, NO_PROXY=NO_PROXY)
        with pytest.raises((ValueError, httpx.InvalidURL)):
            httpx.AsyncClient()
        with caplog.at_level(logging.WARNING, logger="mpp._proxy"):
            routes, skipped = environment_proxies()
            environment_proxies()
        assert "all://" not in routes
        assert routes["https://"] == PROXY
        assert skipped[0] == "ALL_PROXY"
        warnings = [r.getMessage() for r in caplog.records if r.name == "mpp._proxy"]
        assert len([w for w in warnings if "ALL_PROXY" in w]) == 1
        assert not any("secret" in w for w in warnings)

    def test_skips_socks5_without_socksio(
        self, proxy_env, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        monkeypatch.setattr(_proxy, "_has_socksio", lambda: False)
        proxy_env(ALL_PROXY="socks5://proxy.test:1080")
        with caplog.at_level(logging.WARNING, logger="mpp._proxy"):
            assert environment_proxies() == ({}, ("ALL_PROXY",))
        assert "httpx[socks]" in caplog.text
        assert type(async_transport()) is httpx.AsyncHTTPTransport

    def test_detects_socksio(self) -> None:
        assert _proxy._has_socksio() == (importlib.util.find_spec("socksio") is not None)  # pyright: ignore[reportPrivateUsage]

    def test_keeps_socks5_with_socksio(self, proxy_env, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(_proxy, "_has_socksio", lambda: True)
        proxy_env(ALL_PROXY="socks5h://proxy.test:1080")
        assert environment_proxies() == ({"all://": "socks5h://proxy.test:1080"}, ())

    async def test_transports_and_clients_build_with_an_unusable_proxy(self, proxy_env) -> None:
        from mpp.methods.tempo.session.client import SessionManager
        from mpp.x402.siwx import SiwxTransport
        from tests.test_session_client import ACCOUNT

        proxy_env(ALL_PROXY="socks://proxy.test:1080", HTTPS_PROXY=PROXY)
        payments = PaymentTransport(methods=[], trust_env=True, allowed_origins=ANY_ORIGIN)
        inner = payments._inner  # pyright: ignore[reportPrivateUsage]
        assert isinstance(inner, EnvironmentProxyTransport)
        direct = inner.transport_for(httpx.URL("http://mpp.dev/"))
        assert inner.transport_for(httpx.URL("https://mpp.dev/")) is not direct
        await payments.aclose()
        await SiwxTransport(account=object(), trust_env=True).aclose()
        async with SessionManager(account=ACCOUNT, allowed_origins=ANY_ORIGIN):
            pass
        async with async_client() as client:
            assert _is_direct_in_client(client, "http://mpp.dev/")
            assert not _is_direct_in_client(client, "https://mpp.dev/")
