"""Exercise individual wheel installs, without the checkout or dev environment on sys.path."""

import asyncio
import os
import sys
from importlib.metadata import metadata
from pathlib import Path

import httpx


async def quickstart() -> None:
    """Run the FastAPI server example and inspect the unpaid response."""
    readme = metadata("pympp")["Description"]
    code = readme.split("### Server", 1)[1].split("```python\n", 1)[1].split("```", 1)[0]
    scope = {}
    exec(compile(code, "README.md", "exec", dont_inherit=True), scope)
    app = scope["app"]
    assert not app.openapi()["paths"]["/resource"]["get"].get("parameters")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
        response = await client.get("https://example.com/resource")
    assert response.status_code == 402
    assert response.headers["www-authenticate"].startswith("Payment ")


if __name__ == "__main__":
    from importlib import import_module
    from importlib.util import find_spec

    import mpp

    assert (
        not Path(mpp.__file__).resolve().is_relative_to(Path(__file__).resolve().parents[1] / "src")
    )
    profile = sys.argv[1]
    modules = {
        "base": ["mpp.client", "mpp.server"],
        "cdp": ["jwt", "cryptography", "mpp.x402.cdp"],
        "dev": ["pytest", "pytest_asyncio", "hypothesis", "starlette"],
        "fastapi": ["fastapi", "mpp.server"],
        "postgres": ["asyncpg", "mpp.stores.sql"],
        "redis": ["redis", "mpp.stores.redis"],
        "server": ["mpp.server"],
        "sqlite": ["aiosqlite", "mpp.stores.sqlite"],
        "stripe-card": ["stripe", "mpp.methods.stripe.server"],
        "x402": ["x402", "mpp.x402.fastapi"],
    }
    if profile == "quickstart":
        os.environ["MPP_SECRET_KEY"] = "test-only" * 5
        asyncio.run(quickstart())
    else:
        for module in modules[profile]:
            import_module(module)
        if profile == "base":
            # x402 is optional: the client and server load without it.
            assert not [name for name in sys.modules if name.startswith("mpp.x402")]
        if profile == "stripe-card":
            assert find_spec("pytempo") is None
