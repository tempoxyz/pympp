"""Decorator for payment-protected framework endpoints."""

from __future__ import annotations

import dataclasses
import importlib.util
import inspect
import sys
import typing
from collections.abc import Awaitable, Callable
from functools import partial, wraps
from types import SimpleNamespace, UnionType
from typing import TYPE_CHECKING, Any, TypeVar, Union, get_args, get_origin

import httpx

import mpp
from mpp import Credential, Receipt
from mpp._typing import is_dict, is_list
from mpp._x402 import PAYMENT_SIGNATURE_HEADER, X402Input
from mpp.server.http import PaymentRequired, Request, Response

if TYPE_CHECKING:
    from mpp.server.compose import ComposedHandler
    from mpp.server.http import PaymentResult

R = TypeVar("R")


def get_header(request: Any, name: str) -> str | None:
    """Extract an HTTP header from various request types.

    Supports Starlette/FastAPI (request.headers), Django (request.META),
    and any object with a ``headers`` dict-like attribute.
    """
    canonical = "-".join(part.capitalize() for part in name.split("-"))
    if hasattr(request, "headers"):
        return (
            request.headers.get(name)
            or request.headers.get(name.lower())
            or request.headers.get(canonical)
        )
    if hasattr(request, "META"):
        return request.META.get("HTTP_" + name.upper().replace("-", "_"))
    return None


def get_request_url(request: Any) -> str | None:
    """Return the absolute URL of a framework request, when it exposes one.

    Supports Starlette/FastAPI and Flask (``request.url``) and Django
    (``request.build_absolute_uri()``).
    """
    build_absolute_uri = getattr(request, "build_absolute_uri", None)
    if callable(build_absolute_uri):
        try:
            url = build_absolute_uri()
        except Exception:
            url = None
        if isinstance(url, str) and url.startswith(("http://", "https://")):
            return url
    url = getattr(request, "url", None)
    if url is None:
        return None
    text = str(url)
    if not text.startswith(("http://", "https://")):
        return None
    # Starlette rebuilds the URL from the decoded path; take the path from ASGI raw_path
    # so encoded delimiters such as %2F stay distinct from the characters they encode.
    scope = getattr(request, "scope", None)
    raw_path = scope.get("raw_path") if is_dict(scope) else None
    if isinstance(raw_path, bytes) and raw_path:
        try:
            parsed = httpx.URL(text)
            query = parsed.query
            text = str(parsed.copy_with(raw_path=raw_path + (b"?" + query if query else b"")))
        except (httpx.InvalidURL, UnicodeError):
            pass
    return text


def x402_input(request: Any) -> X402Input | None:
    """Return the x402 context of a framework request, or ``None`` without a URL."""
    if request is None:
        return None
    resource_url = get_request_url(request)
    if resource_url is None:
        return None
    return X402Input(
        resource_url=resource_url,
        payment_signature=get_header(request, PAYMENT_SIGNATURE_HEADER.lower()),
        http_method=framework_scope(request).get("http_method", "GET"),
    )


def framework_scope(request: Any) -> dict[str, str]:
    """Extract route/resource/query scope from common framework request objects."""
    scope: dict[str, str] = {}

    raw_scope = getattr(request, "scope", None)
    if is_dict(raw_scope):
        route = raw_scope.get("route")
        route_path = getattr(route, "path", None)
        if isinstance(route_path, str) and route_path:
            scope["route"] = route_path
        if "route" not in scope:
            endpoint = raw_scope.get("endpoint")
            router = raw_scope.get("router")
            routes = getattr(router, "routes", None)
            if is_list(routes):
                for candidate in routes:
                    if getattr(candidate, "endpoint", None) is endpoint:
                        matched_path = getattr(candidate, "path", None)
                        if isinstance(matched_path, str) and matched_path:
                            scope["route"] = matched_path
                        break
        # ASGI raw_path keeps percent-encoding, so distinct paths keep distinct scopes.
        path = raw_scope.get("raw_path")
        path = path.decode("latin-1") if isinstance(path, bytes) else raw_scope.get("path")
        if isinstance(path, str) and path:
            scope["resource"] = path
        query_string = raw_scope.get("query_string")
        if isinstance(query_string, bytes):
            query_string = query_string.decode("latin-1")
        if isinstance(query_string, str) and query_string:
            scope["query"] = query_string

    resolver_match = getattr(request, "resolver_match", None)
    route = getattr(resolver_match, "route", None)
    if isinstance(route, str) and route:
        scope.setdefault("route", route)

    url_rule = getattr(request, "url_rule", None)
    rule = getattr(url_rule, "rule", None)
    if isinstance(rule, str) and rule:
        scope.setdefault("route", rule)

    for attr in ("route", "path_template"):
        value = getattr(request, attr, None)
        if isinstance(value, str) and value:
            scope.setdefault("route", value)

    path = getattr(request, "path", None)
    if isinstance(path, str) and path:
        scope.setdefault("resource", path)

    url = getattr(request, "url", None)
    url_path = getattr(url, "path", None)
    if isinstance(url_path, str) and url_path:
        scope.setdefault("resource", url_path)
    url_query = getattr(url, "query", None)
    if isinstance(url_query, str) and url_query:
        scope.setdefault("query", url_query)

    query_string = getattr(request, "query_string", None)
    if isinstance(query_string, bytes):
        query_string = query_string.decode("latin-1")
    if isinstance(query_string, str) and query_string:
        scope.setdefault("query", query_string)

    meta = getattr(request, "META", None)
    if is_dict(meta):
        query = meta.get("QUERY_STRING")
        if isinstance(query, str) and query:
            scope.setdefault("query", query)

    method = getattr(request, "method", None)
    if not isinstance(method, str) and is_dict(raw_scope):
        method = raw_scope.get("method")
    if isinstance(method, str) and method:
        scope["http_method"] = method.upper()
    return scope


def _framework_headers(request: Any) -> list[tuple[str, str]]:
    headers = getattr(request, "headers", None)
    if headers is not None:
        items = headers.items() if hasattr(headers, "items") else headers
        return [(str(name), str(value)) for name, value in items]
    meta = getattr(request, "META", None)
    if is_dict(meta):
        return [
            (key[5:].replace("_", "-").title(), str(value))
            for key, value in meta.items()
            if key.startswith("HTTP_")
        ]
    return []


async def _framework_body(request: Any, *, strict: bool = False) -> bytes | None:
    """The framework request's body; with ``strict``, a failed read raises instead of
    reading as no body, so an offer that binds the body never issues a Challenge without it."""
    try:
        body = getattr(request, "body", None)
        if body is None and callable(get_data := getattr(request, "get_data", None)):
            # Flask/werkzeug: get_data() caches the body for the endpoint.
            body = get_data()
        if callable(body):
            body = body()
        if inspect.isawaitable(body):
            body = await body
    except Exception:
        if strict:
            raise
        return None
    if isinstance(body, str):
        return body.encode()
    return body if isinstance(body, bytes) and body else None


async def to_request(request: Any, *, read_body: bool = True) -> Request:
    """Convert a framework request (Starlette, FastAPI, Django, Flask) to a :class:`Request`.

    With ``read_body=False`` the request body stream is left untouched.
    """
    return await _to_request(request, read_body=read_body)


async def _to_request(request: Any, *, read_body: bool, strict: bool = False) -> Request:
    """:func:`to_request`; with ``strict``, a body that can't be read raises."""
    scope = framework_scope(request)
    url = get_request_url(request)
    if url is None:
        resource = scope.get("resource", "/")
        url = f"{resource}?{scope['query']}" if scope.get("query") else resource
    return Request(
        scope.get("http_method", "GET"),
        url,
        headers=_framework_headers(request),
        body=await _framework_body(request, strict=strict) if read_body else None,
        route=scope.get("route"),
    )


def to_framework_response(response: Response) -> Any:
    """Convert an engine :class:`Response` to a Starlette response when Starlette is installed.

    Otherwise returns a plain dict with ``status``, ``headers`` and ``body``, marked with
    ``_mpp_challenge`` for 402 responses and ``_mpp_error`` for final errors.
    """
    body = (response.body or b"").decode()
    try:
        from starlette.responses import Response as StarletteResponse
    except ImportError:
        headers: dict[str, Any] = {}
        encoding = response.headers.encoding
        for raw_name, raw_value in response.headers.raw:
            name, value = raw_name.decode(encoding), raw_value.decode(encoding)
            key = "WWW-Authenticate" if name.lower() == "www-authenticate" else name
            if key in headers:
                previous = headers[key]
                headers[key] = (
                    [*previous, value] if isinstance(previous, list) else [previous, value]
                )
            else:
                headers[key] = value
        marker = "_mpp_challenge" if response.status == 402 else "_mpp_error"
        return {marker: True, "status": response.status, "headers": headers, "body": body}
    result = StarletteResponse(
        content=body,
        status_code=response.status,
        media_type=response.headers.get("content-type"),
    )
    for name, value in response.headers.multi_items():
        if name.lower() == "www-authenticate":
            result.headers.append(name, value)
        elif name.lower() != "content-length":
            result.headers[name] = value
    return result


async def _run_payment(handler: ComposedHandler, request: Any) -> PaymentResult:
    """Read only a body the offer needs and never ignore a failed bound-body read."""
    if any(offer.after_handler for offer in getattr(handler, "_offers", ())):
        # These integrations inject the receipt into the endpoint, before anything settles.
        raise TypeError(
            "pay() and the FastAPI integration don't support settle='after-handler'. Call the "
            "route handler and await result.with_receipt() with the endpoint's response instead."
        )
    read_body = getattr(handler, "needs_request_body", True)
    if (
        read_body
        and getattr(request, "_stream_consumed", False) is True
        and not hasattr(request, "_body")
    ):
        return PaymentRequired(
            Response(400, body="Request body unavailable for payment. Use the MPP ASGI middleware.")
        )
    return await handler(
        await _to_request(
            request,
            read_body=read_body,
            strict=getattr(handler, "_binds_request_body", None) is True,
        )
    )


def _signature(endpoint: Any) -> inspect.Signature:
    """The endpoint's signature without evaluating annotations.

    Python 3.14 evaluates deferred annotations on access, so an import used only for type
    checking would raise ``NameError``. Unresolved names stay forward references instead.
    """
    if sys.version_info >= (3, 14):
        from annotationlib import Format

        return inspect.signature(endpoint, annotation_format=Format.FORWARDREF)
    return inspect.signature(endpoint)


def _endpoint_globals(endpoint: Any) -> dict[str, Any]:
    """The module namespace the endpoint's annotations resolve in."""
    target = inspect.unwrap(endpoint)
    while isinstance(target, partial):
        target = inspect.unwrap(target.func)
    if not inspect.isroutine(target):
        target = inspect.unwrap(target.__call__)
    return dict(getattr(target, "__globals__", {}))


def _payment_alias(endpoint: Any, annotation: Any, model: type[Any]) -> bool:
    """Resolve only the candidate alias, with application bindings taking precedence."""
    if annotation is inspect.Parameter.empty:
        return True
    namespace = {
        "mpp": mpp,
        "typing": typing,
        "Any": Any,
        "Optional": typing.Optional,
        "Union": Union,
        model.__name__: model,
        **_endpoint_globals(endpoint),
    }
    hints = SimpleNamespace(__annotations__={"value": annotation})
    try:
        value = typing.get_type_hints(hints, globalns=namespace, include_extras=True)["value"]
    except (AttributeError, NameError, SyntaxError, TypeError):
        return False
    if get_origin(value) in (Union, UnionType):
        args = get_args(value)
        if len(args) != 2 or type(None) not in args:
            return False
        value = next(arg for arg in args if arg is not type(None))
    return value is model or value is Any or value is object


_PAYMENT_PARAMETERS = frozenset({"credential", "receipt", "identity"})
_FASTAPI_MODULES = frozenset({"fastapi", "starlette"})
_COLLECTION_MODULES = frozenset({"collections", "collections.abc"})
_REQUEST_NAMES = frozenset({"request", "_request", "req"})
_FASTAPI_VALUE_MODULES = frozenset({"uuid", "datetime", "decimal", "pathlib", "enum", "pydantic"})


def _resolve_annotation(endpoint: Any, annotation: Any) -> Any:
    """A parameter annotation as a class, with ``Annotated`` unwrapped.

    A string annotation that can't be resolved, such as one imported only for type checking,
    stays a string.
    """
    if isinstance(annotation, str):
        hints = SimpleNamespace(__annotations__={"value": annotation})
        try:
            annotation = typing.get_type_hints(
                hints, globalns=_endpoint_globals(endpoint), include_extras=True
            )["value"]
        except Exception:
            return annotation
    if get_origin(annotation) is typing.Annotated:
        annotation = get_args(annotation)[0]
    return annotation


def _from_fastapi(value: Any) -> bool:
    from fastapi import params

    # Subclasses defined outside FastAPI are markers too, as FastAPI itself decides.
    return type(value).__module__.split(".")[0] == "fastapi" or isinstance(
        value, (params.Depends, params.Param, params.Body)
    )


def _is_data_class(value: Any) -> bool:
    return dataclasses.is_dataclass(value) or typing.is_typeddict(value)


def _is_fastapi_parameter(endpoint: Any, parameter: inspect.Parameter) -> bool:
    """Whether ``parameter`` can only be one FastAPI fills, not a framework request.

    That is a FastAPI default or ``Annotated`` marker (``Depends``, ``Query``), or a
    parameter typed as a plain value (``int``, ``str``, a pydantic model, a dataclass, a
    TypedDict, an enum, a ``Mapping``), a FastAPI or Starlette class other than a request, a
    parameterized type such as ``list[int]``, or untyped with a default, such as ``q=None``.
    Required untyped parameters, untyped ones with a request's name (``request=None``) and
    classes it doesn't know could be a request, so they are not.
    """
    annotation = parameter.annotation
    if _from_fastapi(parameter.default):
        return True
    if annotation is inspect.Parameter.empty:
        # Only its name tells an untyped `request=None` from a query parameter.
        return (
            parameter.default is not inspect.Parameter.empty
            and parameter.name not in _REQUEST_NAMES
        )
    resolved = _resolve_annotation(endpoint, annotation)
    if get_origin(annotation) is typing.Annotated and any(
        _from_fastapi(item) for item in get_args(annotation)[1:]
    ):
        return True
    if isinstance(resolved, type):
        module = resolved.__module__.split(".")[0]
        if any(
            base.__name__ in {"Request", "HTTPConnection"}
            and base.__module__.split(".")[0] in _FASTAPI_MODULES
            for base in resolved.__mro__
        ):
            return False
        return (
            (resolved is not object and module == "builtins")
            or module in _FASTAPI_MODULES
            # Only the collection itself: a framework request can subclass one.
            or resolved.__module__ in _COLLECTION_MODULES
            or _is_data_class(resolved)
            or any(
                base.__module__.split(".")[0] in _FASTAPI_VALUE_MODULES for base in resolved.__mro__
            )
        )
    origin = get_origin(resolved)
    if origin in (Union, UnionType):
        return all(
            arg is type(None) or _is_fastapi_parameter(endpoint, parameter.replace(annotation=arg))
            for arg in get_args(resolved)
        )
    if isinstance(origin, type):
        # A subscripted class, such as `list[int]` or a generic framework `Request[App]`.
        return _is_fastapi_parameter(endpoint, parameter.replace(annotation=origin))
    return origin is not None


def _is_fastapi_endpoint(endpoint: Any, sig: inspect.Signature, session: bool = False) -> bool:
    """Whether ``endpoint`` is a FastAPI endpoint rather than one that takes the request first.

    A FastAPI endpoint is an ``async def`` that declares no parameter besides the payment ones,
    whose first parameter is positively one FastAPI fills (see ``_is_fastapi_parameter``), or
    that declares a FastAPI ``Response`` parameter, unless the method is a session or the
    endpoint takes variadic or positional-only parameters, which the FastAPI decorator rejects.
    It needs FastAPI installed. An endpoint with
    the legacy ``_credential`` or ``_receipt`` parameters keeps the request-first contract, as
    does anything else, such as Django and Flask views or an endpoint whose first parameter could
    be a request.
    """
    if not inspect.iscoroutinefunction(endpoint) or importlib.util.find_spec("fastapi") is None:
        return False
    if sig.parameters.keys() & {"_credential", "_receipt"}:
        return False  # The request-first contract injects these legacy aliases.
    parameters = list(sig.parameters.values())
    first = next((p for p in parameters if p.name not in _PAYMENT_PARAMETERS), None)
    if first is None:
        return True
    if first.kind in (first.POSITIONAL_ONLY, first.VAR_POSITIONAL, first.VAR_KEYWORD):
        return False
    if _is_fastapi_parameter(endpoint, first):
        return True
    if session or any(
        p.kind in (p.POSITIONAL_ONLY, p.VAR_POSITIONAL, p.VAR_KEYWORD) for p in parameters
    ):
        return False
    return any(
        isinstance(resolved := _resolve_annotation(endpoint, p.annotation), type)
        and any(
            base.__name__ == "Response" and base.__module__.split(".")[0] in _FASTAPI_MODULES
            for base in resolved.__mro__
        )
        for p in parameters
        if p.annotation is not inspect.Parameter.empty
    )


def pay(
    handler: ComposedHandler,
) -> Callable[
    [Callable[..., Awaitable[R]]],
    Callable[..., Awaitable[R | Any]],
]:
    """Require payment for a framework or FastAPI endpoint.

    Runs the route handler and returns its Challenge, or calls the endpoint and attaches the
    Receipt to its response. The endpoint can request ``credential``, ``receipt`` and
    ``identity`` by name.

    For Django, Flask and similar views, the framework request is converted to a
    :class:`Request` and the endpoint declares it first. Other parameters come from the framework.

    With FastAPI installed, an ``async def`` endpoint that doesn't take the request first, or
    that declares a ``Response`` parameter, is a FastAPI endpoint. Payment runs after FastAPI
    validates the parameters, and the endpoint returns data or a response. Declare only the
    payment parameters you use, and ``Request`` or ``Response`` parameters to receive those.
    Apply it below the route decorator. For sessions, use the ASGI middleware.

    Example:
        mpp = Mpp(methods=tempo.charge(recipient="0x..."))

        @app.get("/paid")
        @pay(mpp.charge(amount="0.50"))
        async def paid(request, credential, receipt):
            return JSONResponse({"payer": receipt.payer})

        @app.get("/report/{item}")
        @pay(mpp.charge(amount="0.50"))
        async def report(item: int, receipt: Receipt):
            return {"item": item, "payer": receipt.payer}
    """

    def decorator(endpoint: Callable[..., Awaitable[R]]) -> Callable[..., Awaitable[R | Any]]:
        sig = _signature(endpoint)
        session = any(method.intent == "session" for method in getattr(handler, "methods", ()))
        if _is_fastapi_endpoint(endpoint, sig, session):
            from mpp.server._fastapi import fastapi_pay

            return fastapi_pay(handler)(endpoint)
        injected = {"credential": "credential", "receipt": "receipt", "identity": "identity"}
        # Older endpoints may prefix either unused positional argument with "_".
        for name, model in (("credential", Credential), ("receipt", Receipt)):
            alias = sig.parameters.get("_" + name)
            if (
                name not in sig.parameters
                and alias is not None
                and alias.kind in (alias.POSITIONAL_ONLY, alias.POSITIONAL_OR_KEYWORD)
                and alias.default is inspect.Parameter.empty
                and _payment_alias(endpoint, alias.annotation, model)
            ):
                injected[alias.name] = name
        for name in injected.keys() & sig.parameters.keys():
            if sig.parameters[name].kind == inspect.Parameter.VAR_KEYWORD:
                raise TypeError(f"Use a named payment parameter for {name}")
        params = [p for name, p in sig.parameters.items() if name not in injected]
        public = sig.replace(parameters=params)
        request_param_name = params[0].name if params else "request"
        # A transparent wrapper without @wraps hides the original positional contract.
        opaque = (
            bool(params)
            and params[0].kind == inspect.Parameter.VAR_POSITIONAL
            and not (sig.parameters.keys() & injected.keys())
        )
        accepts_kwargs = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
        positional = sum(p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD) for p in params)
        accepts_args = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)

        @wraps(endpoint)
        async def wrapper(*args: Any, **kwargs: Any) -> R | Any:
            request_obj = args[0] if args else kwargs.get(request_param_name)
            if request_obj is None:
                raise TypeError(
                    f"Missing request argument '{request_param_name}'. "
                    "The decorated handler must receive a request object as its first argument."
                )
            if not accepts_kwargs:
                kwargs = {k: v for k, v in kwargs.items() if k in public.parameters}
            bound = public.bind(*(args if accepts_args else args[:positional]), **kwargs)
            bound.apply_defaults()
            result = await _run_payment(handler, request_obj)
            if isinstance(result, PaymentRequired):
                return to_framework_response(result.challenge)
            if result.response is not None:
                # The payment method handled the request (a management action).
                return to_framework_response(result.response)
            if opaque:
                return result.with_receipt(
                    await endpoint(request_obj, result.credential, result.receipt)
                )
            for name, attribute in injected.items():
                if name in sig.parameters:
                    value = getattr(result, attribute)
                    variadic = sig.parameters[name].kind == inspect.Parameter.VAR_POSITIONAL
                    bound.arguments[name] = (value,) if variadic else value
            call = inspect.BoundArguments(sig, bound.arguments)
            response = await endpoint(*call.args, **call.kwargs)
            return result.with_receipt(response)

        wrapper.__signature__ = public  # type: ignore[attr-defined]
        return wrapper

    return decorator
