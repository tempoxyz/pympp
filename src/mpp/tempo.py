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
def charge(*, recipient: str, **options: Any) -> list[ServerMethod]: ...


def charge(
    *, account: TempoAccount | None = None, recipient: str | None = None, **options: Any
) -> ClientMethod | list[ServerMethod]:
    """Pass an account to pay or a recipient to charge, plus the respective method options."""
    if account is not None and recipient is None:
        from mpp.methods.tempo import client

        return client.charge(account=account, **options)
    if recipient is not None and account is None:
        from mpp.methods.tempo import server

        return server.charge(recipient=recipient, **options)
    raise TypeError("Provide exactly one of account or recipient")
