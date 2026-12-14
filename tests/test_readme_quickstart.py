"""Run the documented server exactly as a reader would, without making a payment."""

import pytest

from scripts.check_wheel import quickstart


@pytest.mark.asyncio
async def test_fastapi_quickstart(monkeypatch):
    monkeypatch.setenv("MPP_SECRET_KEY", "test-only" * 5)
    await quickstart()
