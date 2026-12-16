"""Events a server method emits outside a payment request, such as a session settlement.

A method forwards them to every :class:`~mpp.server.Mpp` it is configured on (mppx
``server/internal/methodEvents.ts``).
"""

from __future__ import annotations

import weakref
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from mpp.events import EventDispatcher


class MethodEvents:
    """Forwards one server method's events to the event dispatchers of its ``Mpp`` instances.

    Dispatchers are held weakly, so a method shared by short-lived ``Mpp`` instances does not
    keep them alive. An ``Mpp`` holds reference cycles, so a discarded instance keeps receiving
    events until the garbage collector frees it: share one ``Mpp`` per method rather than
    discarding instances whose handlers must stop. The dispatcher isolates handler errors.
    """

    def __init__(self) -> None:
        self._subscribers: list[tuple[weakref.ref[EventDispatcher], dict[str, str]]] = []

    def subscribe(self, dispatcher: EventDispatcher, *, name: str, intent: str) -> None:
        """Forward this method's events to ``dispatcher``, naming the method in each payload."""
        self._prune()
        if any(ref() is dispatcher for ref, _ in self._subscribers):
            return
        self._subscribers.append((weakref.ref(dispatcher), {"name": name, "intent": intent}))

    def size(self) -> int:
        """Number of live subscriptions."""
        self._prune()
        return len(self._subscribers)

    async def emit(self, name: str, payload: Mapping[str, Any]) -> None:
        """Emit ``name`` with ``payload`` and the method to every live dispatcher."""
        for ref, method in list(self._subscribers):
            dispatcher = ref()
            if dispatcher is None:
                continue
            await dispatcher.emit(name, {**payload, "method": dict(method)})
        self._prune()

    def _prune(self) -> None:
        self._subscribers = [entry for entry in self._subscribers if entry[0]() is not None]
