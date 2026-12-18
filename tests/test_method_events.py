"""Server method events forwarded to every Mpp a method is configured on."""

from __future__ import annotations

import gc
from typing import Any

from mpp.events import EventDispatcher
from mpp.server._method_events import MethodEvents


async def test_forwards_to_each_dispatcher_once_with_the_method() -> None:
    events = MethodEvents()
    first, second = EventDispatcher(), EventDispatcher()
    seen: list[tuple[str, dict[str, Any]]] = []
    first.on("settlement.success", lambda payload: seen.append(("first", payload)))
    second.on("settlement.success", lambda payload: seen.append(("second", payload)))

    events.subscribe(first, name="tempo", intent="session")
    events.subscribe(first, name="tempo", intent="session")
    events.subscribe(second, name="tempo", intent="session")
    await events.emit("settlement.success", {"tx_hash": "0x1"})

    assert events.size() == 2
    assert seen == [
        ("first", {"tx_hash": "0x1", "method": {"name": "tempo", "intent": "session"}}),
        ("second", {"tx_hash": "0x1", "method": {"name": "tempo", "intent": "session"}}),
    ]


async def test_a_failing_handler_does_not_stop_other_dispatchers() -> None:
    events = MethodEvents()
    first, second = EventDispatcher(), EventDispatcher()
    seen: list[str] = []

    def boom(_payload: Any) -> None:
        raise RuntimeError("handler failed")

    first.on("settlement.failed", boom)
    second.on("settlement.failed", lambda _payload: seen.append("second"))
    events.subscribe(first, name="tempo", intent="session")
    events.subscribe(second, name="tempo", intent="session")

    await events.emit("settlement.failed", {"channel_id": "0x1"})

    assert seen == ["second"]


async def test_holds_dispatchers_weakly() -> None:
    events = MethodEvents()
    dispatcher = EventDispatcher()
    events.subscribe(dispatcher, name="tempo", intent="session")
    assert events.size() == 1

    del dispatcher
    gc.collect()

    assert events.size() == 0
    await events.emit("settlement.success", {})
