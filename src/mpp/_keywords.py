"""Keyword arguments an overridable hook accepts, so older overrides keep working."""

from __future__ import annotations

import inspect
from typing import Any


def accepted_keywords(function: Any, names: tuple[str, ...]) -> frozenset[str]:
    """The keyword arguments among ``names`` that ``function`` accepts.

    Hooks gain keyword arguments over time; a subclass or callable written against an older
    signature is called without the ones it does not take. A signature that can't be read
    is taken to accept them all.
    """
    try:
        parameters = inspect.signature(function).parameters.values()
    except (TypeError, ValueError):
        return frozenset(names)
    if any(parameter.kind is inspect.Parameter.VAR_KEYWORD for parameter in parameters):
        return frozenset(names)
    accepted = {
        parameter.name
        for parameter in parameters
        if parameter.kind
        in (inspect.Parameter.KEYWORD_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    }
    return frozenset(name for name in names if name in accepted)
