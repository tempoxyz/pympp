"""Server negotiation of the Accept-Payment request header (mppx ``AcceptPayment``).

Composed routes drop the offers a client gives ``q=0`` and order the rest by its q-values
(draft-httpauth-payment, Accept-Payment). A header that does not parse, or that no offer
matches, leaves the offers as they are.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TypeVar

_T = TypeVar("_T")

_ENTRY_RE = re.compile(
    r"^(?P<method>[^/;\s]+|\*)\s*/\s*(?P<intent>[^/;\s]+|\*)(?P<params>(?:\s*;\s*.+)?)$"
)
_PARAM_RE = re.compile(r"^(?P<name>[A-Za-z0-9_-]+)\s*=\s*(?P<value>\S+)$")
_Q_RE = re.compile(r"^0(?:\.\d{0,3})?$|^1(?:\.0{0,3})?$")
_TOKEN_RE = re.compile(r"^[a-z0-9-]+$")


@dataclass(frozen=True, slots=True)
class _Entry:
    method: str
    intent: str
    q: float
    index: int

    def matches(self, method: str, intent: str) -> bool:
        return self.method in ("*", method) and self.intent in ("*", intent)

    @property
    def specificity(self) -> int:
        return int(self.method != "*") + int(self.intent != "*")


def _parse(header: str) -> list[_Entry]:
    """Parse an Accept-Payment value; raises ValueError when it is invalid."""
    parts = [part.strip() for part in re.split(r"\s*,\s*", header) if part.strip()]
    if not parts:
        raise ValueError("Accept-Payment header is empty")
    entries: list[_Entry] = []
    for index, part in enumerate(parts):
        match = _ENTRY_RE.match(part)
        if match is None:
            raise ValueError(f"Invalid Accept-Payment entry: {part}")
        method, intent = match.group("method"), match.group("intent")
        for value in (method, intent):
            if value != "*" and not _TOKEN_RE.match(value):
                raise ValueError(f"Invalid Accept-Payment entry: {part}")
        q = 1.0
        for param in re.split(r"\s*;\s*", match.group("params") or ""):
            if not param:
                continue
            parameter = _PARAM_RE.match(param)
            if parameter is None:
                raise ValueError(f"Invalid Accept-Payment parameter: {param}")
            if parameter.group("name") != "q":
                continue
            if not _Q_RE.match(parameter.group("value")):
                raise ValueError(f"Invalid q-value in Accept-Payment entry: {part}")
            q = float(parameter.group("value"))
        entries.append(_Entry(method, intent, q, index))
    return entries


def _best(method: str, intent: str, entries: Sequence[_Entry]) -> _Entry | None:
    """The most specific matching entry, then the highest q, then the first declared."""
    best: _Entry | None = None
    for entry in entries:
        if not entry.matches(method, intent):
            continue
        if best is None or (entry.specificity, entry.q, -entry.index) > (
            best.specificity,
            best.q,
            -best.index,
        ):
            best = entry
    return best


def negotiate(
    header: str | None, offers: Sequence[_T], key: Callable[[_T], tuple[str, str]]
) -> list[_T]:
    """Order ``offers`` by an Accept-Payment header, dropping those it gives ``q=0``.

    ``key`` returns an offer's (method, intent). Without a header, with one that does not
    parse, or when no offer remains, the offers are returned unchanged, as in mppx.
    """
    if not header:
        return list(offers)
    try:
        entries = _parse(header)
    except ValueError:
        return list(offers)
    ranked: list[tuple[float, int, _T]] = []
    for index, offer in enumerate(offers):
        match = _best(*key(offer), entries)
        if match is not None and match.q > 0:
            ranked.append((match.q, index, offer))
    if not ranked:
        return list(offers)
    ranked.sort(key=lambda item: (-item[0], item[1]))
    return [offer for _, _, offer in ranked]
