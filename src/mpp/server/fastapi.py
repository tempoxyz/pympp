"""Deprecated: use :func:`mpp.server.pay`, which also protects FastAPI endpoints."""

import warnings
from collections.abc import Awaitable, Callable
from typing import TypeVar

from mpp.server._fastapi import fastapi_pay
from mpp.server.compose import ComposedHandler

try:
    from fastapi import Response
except ModuleNotFoundError as exc:
    raise ImportError('Install FastAPI support with pip install "pympp[fastapi]"') from exc

__all__ = ["pay"]

_R = TypeVar("_R")


def pay(
    handler: ComposedHandler,
) -> Callable[[Callable[..., Awaitable[_R]]], Callable[..., Awaitable[_R | Response]]]:
    """Deprecated alias of :func:`mpp.server.pay` for FastAPI endpoints.

    Warns with :class:`DeprecationWarning` and applies the FastAPI behavior to every endpoint,
    as before: async endpoints only, named parameters only, request and response injected on
    demand. ``mpp.server.pay`` selects it by itself for endpoints that don't take the request
    as their first parameter.
    """
    warnings.warn(
        "mpp.server.fastapi.pay is deprecated; use mpp.server.pay, which handles FastAPI endpoints",
        DeprecationWarning,
        stacklevel=2,
    )
    return fastapi_pay(handler)
