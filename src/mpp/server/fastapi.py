"""FastAPI payment dependencies for endpoints returning JSON data.

Create dependencies before starting the application. Use the framework-neutral
``@pay`` decorator instead for endpoints returning their own Response objects:
FastAPI discards dependency headers when a route returns a concrete Response.
"""

from collections.abc import Awaitable, Callable

from mpp import Receipt
from mpp.server.compose import ComposedHandler
from mpp.server.decorator import _run_payment, to_framework_response
from mpp.server.http import PaymentRequired, Response

try:
    from fastapi import FastAPI, Request
    from fastapi import Response as FastAPIResponse
except ModuleNotFoundError as exc:
    raise ImportError('Install FastAPI support with pip install "pympp[fastapi]"') from exc

__all__ = ["payment"]


class _PaymentResponse(Exception):
    def __init__(self, response: Response) -> None:
        self.response = response


async def _respond(request: Request, exc: Exception) -> FastAPIResponse:
    assert isinstance(exc, _PaymentResponse)
    return to_framework_response(exc.response)


def payment(
    app: FastAPI, handler: ComposedHandler
) -> Callable[[Request, FastAPIResponse], Awaitable[Receipt]]:
    """Make a FastAPI dependency that supplies the verified Receipt.

    Use ``Depends(payment(app, server.charge(amount="0.50")))`` on a route returning
    ordinary data. Like any dependency, it can run before endpoint argument validation.
    Validate inputs before payment if a rejected request must not be charged.
    """
    # HTTPException would JSON-wrap the body and collapse repeated Challenge headers.
    app.add_exception_handler(_PaymentResponse, _respond)

    async def verify(request: Request, response: FastAPIResponse) -> Receipt:
        result = await _run_payment(handler, request)
        if isinstance(result, PaymentRequired):
            raise _PaymentResponse(result.challenge)
        if result.response is not None:
            raise _PaymentResponse(result.response)
        result.with_receipt(response)
        return result.receipt

    return verify
