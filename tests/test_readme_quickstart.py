"""Run the documented server exactly as a reader would, without making a payment."""

from pathlib import Path

import httpx
import pytest


@pytest.mark.asyncio
@pytest.mark.no_default_store
async def test_fastapi_quickstart(monkeypatch):
    monkeypatch.setenv("MPP_SECRET_KEY", "test-only" * 5)
    readme = (Path(__file__).parents[1] / "README.md").read_text()
    code = readme.split("### Server", 1)[1].split("```python\n", 1)[1].split("```", 1)[0]
    scope = {}
    exec(compile(code, "README.md", "exec", dont_inherit=True), scope)
    app = scope["app"]
    assert not app.openapi()["paths"]["/resource"]["get"].get("parameters")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
        response = await client.get("https://example.com/resource")
    assert response.status_code == 402
    assert response.headers["www-authenticate"].startswith("Payment ")
