"""Protect FastAPI endpoints after validation, before running application code.

`mpp.server.pay` uses this for FastAPI endpoints (see `decorator._is_fastapi_endpoint`).
"""

import inspect
from collections.abc import Awaitable, Callable
from functools import partial, wraps
from types import SimpleNamespace
from typing import Annotated, Any, ForwardRef, TypeVar, get_args, get_origin, get_type_hints

from mpp import Credential, Receipt
from mpp.identity import Results
from mpp.server.compose import ComposedHandler
from mpp.server.decorator import _run_payment, _signature, to_framework_response
from mpp.server.http import PaymentRequired

try:
    from fastapi import Request, Response
except ModuleNotFoundError as exc:
    raise ImportError('Install FastAPI support with pip install "pympp[fastapi]"') from exc

__all__ = ["fastapi_pay"]

_R = TypeVar("_R")


def fastapi_pay(
    handler: ComposedHandler,
) -> Callable[[Callable[..., Awaitable[_R]]], Callable[..., Awaitable[_R | Response]]]:
    """Charge only after FastAPI validates the endpoint's parameters.

    Use async endpoints. For sessions, use the ASGI middleware so management
    requests do not require the content body. Apply below the FastAPI route decorator.
    Return data or a Response. Declare
    ``receipt``, ``credential`` or ``identity`` to receive verified values.
    """

    def decorate(endpoint: Callable[..., Awaitable[_R]]) -> Callable[..., Awaitable[_R | Response]]:
        if not inspect.iscoroutinefunction(endpoint):
            raise TypeError("FastAPI payment endpoints require async def")
        if any(method.intent == "session" for method in handler.methods):
            raise TypeError("Use the MPP ASGI middleware for session routes")
        # Payment annotations can be imported only for type checking. Keep application
        # bindings authoritative, including Annotated dependency metadata.
        namespace = {"Credential": Credential, "Receipt": Receipt, "Results": Results}
        target = inspect.unwrap(endpoint)
        while isinstance(target, partial):
            target = inspect.unwrap(target.func)
        namespace.update(getattr(target, "__globals__", {}))

        def resolve(value: Any) -> Any:
            # A quoted annotation under postponed evaluation can still be a string.
            if isinstance(value, str | ForwardRef):
                hints = SimpleNamespace(__annotations__={"value": value})
                value = get_type_hints(hints, globalns=namespace, include_extras=True)["value"]
            return None if value is type(None) else value

        try:
            signature = inspect.signature(endpoint, eval_str=True, globals=namespace)
        except NameError:
            # An annotation imported only for type checking can't be evaluated here, and Python
            # 3.14 evaluates in the original module before applying globals. Resolve one
            # annotation at a time and leave an unresolvable return annotation as written.
            signature = _signature(endpoint)
            try:
                return_annotation = resolve(signature.return_annotation)
            except NameError:
                return_annotation = signature.return_annotation
            signature = signature.replace(
                parameters=[
                    p.replace(annotation=resolve(p.annotation))
                    for p in signature.parameters.values()
                ],
                return_annotation=return_annotation,
            )
        injected = {"credential", "receipt", "identity"}.intersection(signature.parameters)
        for name in injected:
            param = signature.parameters[name]
            # Resolve only this parameter, keeping dependency metadata intact.
            annotation = resolve(param.annotation)
            if param.default is not inspect.Parameter.empty or get_origin(annotation) is Annotated:
                raise TypeError(f"Use a plain parameter for {name}; rename framework dependencies")
        params = [p for p in signature.parameters.values() if p.name not in injected]
        if any(
            p.kind in (p.POSITIONAL_ONLY, p.VAR_POSITIONAL, p.VAR_KEYWORD)
            for p in signature.parameters.values()
        ):
            raise TypeError("FastAPI payment endpoints require named parameters")

        def framework_parameter(name: str, cls: type[Any]) -> str:
            for p in params:
                try:
                    annotation = resolve(p.annotation)
                except NameError:
                    continue
                if get_origin(annotation) is Annotated:
                    annotation = get_args(annotation)[0]
                if isinstance(annotation, type) and issubclass(annotation, cls):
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
