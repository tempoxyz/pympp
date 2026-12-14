"""Protect FastAPI endpoints after validation, before running application code."""

import inspect
from collections.abc import Awaitable, Callable
from functools import wraps
from typing import Any, TypeVar

from mpp.server.compose import ComposedHandler
from mpp.server.decorator import _run_payment, to_framework_response
from mpp.server.http import PaymentRequired

try:
    from fastapi import Request, Response
except ModuleNotFoundError as exc:
    raise ImportError('Install FastAPI support with pip install "pympp[fastapi]"') from exc

__all__ = ["pay"]

_R = TypeVar("_R")


def pay(
    handler: ComposedHandler,
) -> Callable[[Callable[..., Awaitable[_R]]], Callable[..., Awaitable[_R | Response]]]:
    """Charge only after FastAPI validates the endpoint's parameters.

    Apply below the FastAPI route decorator. Return data or a Response. Declare
    ``receipt``, ``credential`` or ``identity`` to receive verified values.
    """

    def decorate(endpoint: Callable[..., Awaitable[_R]]) -> Callable[..., Awaitable[_R | Response]]:
        signature = inspect.signature(endpoint, eval_str=True)
        injected = {"credential", "receipt", "identity"}.intersection(signature.parameters)
        params = [p for p in signature.parameters.values() if p.name not in injected]
        if any(p.kind in (p.POSITIONAL_ONLY, p.VAR_POSITIONAL, p.VAR_KEYWORD) for p in params):
            raise TypeError("FastAPI payment endpoints require named parameters")

        def framework_parameter(name: str, cls: type[Any]) -> str:
            for p in params:
                if p.annotation is cls:
                    return p.name
            if name in signature.parameters:
                raise TypeError(f"{name} is reserved for FastAPI")
            params.append(inspect.Parameter(name, inspect.Parameter.KEYWORD_ONLY, annotation=cls))
            return name

        request_name = framework_parameter("_mpp_request", Request)
        response_name = framework_parameter("_mpp_response", Response)

        @wraps(endpoint)
        async def wrapper(**kwargs: Any) -> _R | Response:
            request = kwargs[request_name]
            response = kwargs[response_name]
            result = await _run_payment(handler, request)
            if isinstance(result, PaymentRequired):
                return to_framework_response(result.challenge)
            if result.response is not None:
                return to_framework_response(result.response)

            for name in (request_name, response_name):
                if name not in signature.parameters:
                    del kwargs[name]
            for name in injected:
                kwargs[name] = getattr(result, name)
            data = await endpoint(**kwargs)
            # FastAPI uses the injected response headers only when serializing plain data.
            result.with_receipt(data if isinstance(data, Response) else response)
            return data

        wrapper.__signature__ = signature.replace(parameters=params)  # type: ignore[attr-defined]
        return wrapper

    return decorate
