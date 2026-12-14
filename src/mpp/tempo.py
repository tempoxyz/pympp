"""Configure a Tempo charge for a payer (account) or seller (recipient)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, overload

from mpp.methods.tempo import TempoAccount
from mpp.runtime import ClientMethod

if TYPE_CHECKING:
    from mpp.server import ServerMethod

__all__ = ["TempoAccount", "charge"]


@overload
def charge(*, account: TempoAccount, **options: Any) -> ClientMethod: ...


@overload
def charge(*, recipient: str | None = None, **options: Any) -> list[ServerMethod]: ...


def charge(
    *, account: TempoAccount | None = None, recipient: str | None = None, **options: Any
) -> ClientMethod | list[ServerMethod]:
    """Pass an account to pay. Otherwise configure a seller, optionally setting a recipient."""
    if account is not None and recipient is None:
        from mpp.methods.tempo import client

        return client.charge(account=account, **options)
    if account is None:
        from mpp.methods.tempo import server

        return server.charge(recipient=recipient, **options)
    raise TypeError("Cannot supply both account and recipient")
