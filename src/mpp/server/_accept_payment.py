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

# The parameters run to the end in one pass (DOTALL): a "\s*" beside a ".+" that stops at a
# newline would try every split of a whitespace run before failing. A line break in them is
# refused afterwards, as mppx's ".+" refuses it.
_ENTRY_RE = re.compile(
    r"^(?P<method>[^/;\s]+|\*)\s*/\s*(?P<intent>[^/;\s]+|\*)(?P<params>(?:\s*;.+)?)$",
    re.DOTALL,
)
_LINE_BREAKS = frozenset("\n\r\u2028\u2029")
_PARAM_RE = re.compile(r"^(?P<name>[A-Za-z0-9_-]+)\s*=\s*(?P<value>\S+)$")
_Q_RE = re.compile(r"^0(?:\.\d{0,3})?$|^1(?:\.0{0,3})?$")
_TOKEN_RE = re.compile(r"^[a-z0-9_-]+$")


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
    # str.split rather than a regex split: whitespace runs cost linear time, not quadratic.
    parts = [part.strip() for part in header.split(",") if part.strip()]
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
        params = match.group("params") or ""
        if not _LINE_BREAKS.isdisjoint(params):
            raise ValueError(f"Invalid Accept-Payment entry: {part}")
        q = 1.0
        for param in (param.strip() for param in params.split(";")):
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


def _index(entries: Sequence[_Entry]) -> dict[tuple[str, str], _Entry]:
    """The highest-q, then first-declared, entry for each (method, intent) pattern."""
    best: dict[tuple[str, str], _Entry] = {}
    for entry in entries:
        current = best.get((entry.method, entry.intent))
        if current is None or entry.q > current.q:
            best[(entry.method, entry.intent)] = entry
    return best


def _best(method: str, intent: str, index: dict[tuple[str, str], _Entry]) -> _Entry | None:
    """The most specific matching entry, then the highest q, then the first declared."""
    exact = index.get((method, intent))
    if exact is not None:
        return exact
    partial = [
        entry for entry in (index.get((method, "*")), index.get(("*", intent))) if entry is not None
    ]
    if partial:
        return max(partial, key=lambda entry: (entry.q, -entry.index))
    return index.get(("*", "*"))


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
        entries = _index(_parse(header))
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
